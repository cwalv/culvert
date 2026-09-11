use std::sync::Arc;

use anyhow::{Context, Result};
use axum::routing::get;
use axum::Router;

use crate::cli::ServeArgs;
use crate::forward::{self, Forward};
use crate::keys;
use crate::mux::Mux;
use crate::secure::SecureChannel;
use crate::transport::http::{transport_router, ServerTransport};

pub async fn run(args: ServeArgs) -> Result<()> {
    // Validate keys and forwards up front so misconfiguration fails fast.
    let our_key = keys::load_secret(&args.our_key)?;
    let peer_pub = keys::load_public(&args.peer_pub)?;
    let forwards: Vec<Forward> = args
        .forwards
        .iter()
        .map(|s| Forward::parse(s))
        .collect::<Result<_>>()?;

    let base = normalize_base(&args.base_path);
    let app = build_router(&base, our_key, peer_pub, forwards.clone());

    let listener = tokio::net::TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("bind {}", args.listen))?;

    let shown_base = if base.is_empty() { "/" } else { base.as_str() };
    tracing::info!(
        listen = %args.listen,
        base = %shown_base,
        forwards = forwards.len(),
        "culvert serve: listening (noise + mux + forwarder wired)"
    );
    for f in &forwards {
        tracing::info!("  forward: listen {:?} => peer dials {:?}", f.listen, f.dial_on_peer);
    }

    axum::serve(listener, app).await.context("axum serve")?;
    Ok(())
}

/// Trim a trailing slash; "/" becomes "" (mount routes at the root).
fn normalize_base(base: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    trimmed.to_string()
}

fn build_router(base: &str, our_key: Vec<u8>, peer_pub: Vec<u8>, forwards: Vec<Forward>) -> Router {
    let handler = move |t: ServerTransport| {
        let our_key = our_key.clone();
        let peer_pub = peer_pub.clone();
        let forwards = forwards.clone();
        async move { handle_session(t, our_key, peer_pub, forwards).await }
    };
    let routes = transport_router(handler).route("/healthz", get(healthz));
    if base.is_empty() {
        routes
    } else {
        Router::new().nest(base, routes)
    }
}

/// One client session: complete the Noise handshake, start the mux, then run
/// both directions of the forwarder — this side's own `--forward` listeners,
/// and dialing out for every `Open` the client sends.
async fn handle_session(t: ServerTransport, our_key: Vec<u8>, peer_pub: Vec<u8>, forwards: Vec<Forward>) {
    let chan = match SecureChannel::responder(Box::new(t), &our_key, &peer_pub).await {
        Ok(chan) => chan,
        Err(e) => {
            tracing::warn!("noise responder handshake failed: {e:#}");
            return;
        }
    };
    let mux = Arc::new(Mux::start(chan, false));
    let listen_side = forward::run_listen_side(mux.clone(), forwards);
    let accept_side = forward::run_accept_side(mux);
    let (listen_res, accept_res) = tokio::join!(listen_side, accept_side);
    if let Err(e) = listen_res {
        tracing::warn!("forward listen side ended: {e:#}");
    }
    if let Err(e) = accept_res {
        tracing::warn!("forward accept side ended: {e:#}");
    }
}

async fn healthz() -> &'static str {
    "culvert ok\n"
}

#[cfg(test)]
mod tests {
    use super::normalize_base;

    #[test]
    fn base_normalization() {
        assert_eq!(normalize_base("/"), "");
        assert_eq!(normalize_base(""), "");
        assert_eq!(normalize_base("/culvert"), "/culvert");
        assert_eq!(normalize_base("/culvert/"), "/culvert");
    }
}
