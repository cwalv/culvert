use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::routing::get;
use axum::Router;

use crate::cli::ServeArgs;
use crate::forward::{self, DialPolicy, Forward};
use crate::keys;
use crate::mux::Mux;
use crate::secure::SecureChannel;
use crate::transport::http::{transport_router, ServerTransport};
use crate::transport::ws::{ws_router, WsServerTransport};
use crate::transport::Transport;

pub async fn run(args: ServeArgs) -> Result<()> {
    // Validate keys and forwards up front so misconfiguration fails fast.
    let our_key = keys::load_secret(&args.our_key)?;
    let peer_pub = keys::load_public(&args.peer_pub)?;
    let forwards: Vec<Forward> = args
        .forwards
        .iter()
        .map(|s| Forward::parse(s))
        .collect::<Result<_>>()?;
    let policy = Arc::new(DialPolicy::parse(&args.allow_dial)?);

    let base = normalize_base(&args.base_path);
    let app = build_router(&base, our_key, peer_pub, forwards.clone(), policy.clone());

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
        tracing::info!(
            "  forward: listen {:?} => peer dials {:?}",
            f.listen,
            f.dial_on_peer
        );
    }
    log_dial_policy(&policy);

    axum::serve(listener, app).await.context("axum serve")?;
    Ok(())
}

/// Trim a trailing slash; "/" becomes "" (mount routes at the root).
fn normalize_base(base: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    trimmed.to_string()
}

/// A [`ServerTransport`] (`/poll`+`/push`, reconnectable) and a
/// [`WsServerTransport`] (`/ws`, one connection per session) both end up here
/// boxed as a plain [`Transport`] — the session handler (Noise + mux +
/// forwarder) below is oblivious to which one it got.
type SessionHandler =
    dyn Fn(Box<dyn Transport>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync;

fn build_router(
    base: &str,
    our_key: Vec<u8>,
    peer_pub: Vec<u8>,
    forwards: Vec<Forward>,
    policy: Arc<DialPolicy>,
) -> Router {
    let handler: Arc<SessionHandler> = Arc::new(move |t: Box<dyn Transport>| {
        let our_key = our_key.clone();
        let peer_pub = peer_pub.clone();
        let forwards = forwards.clone();
        let policy = policy.clone();
        Box::pin(async move { handle_session(t, our_key, peer_pub, forwards, policy).await })
    });

    let poll_handler = {
        let handler = handler.clone();
        move |t: ServerTransport| (handler)(Box::new(t))
    };
    let ws_handler = {
        let handler = handler.clone();
        move |t: WsServerTransport| (handler)(Box::new(t))
    };

    let routes = transport_router(poll_handler)
        .merge(ws_router(ws_handler))
        .route("/healthz", get(healthz));
    if base.is_empty() {
        routes
    } else {
        Router::new().nest(base, routes)
    }
}

/// One client session: complete the Noise handshake, start the mux, then run
/// both directions of the forwarder — this side's own `--forward` listeners,
/// and dialing out for every `Open` the client sends. Runs identically
/// whether the transport underneath is `/poll`+`/push` or `/ws`.
async fn handle_session(
    t: Box<dyn Transport>,
    our_key: Vec<u8>,
    peer_pub: Vec<u8>,
    forwards: Vec<Forward>,
    policy: Arc<DialPolicy>,
) {
    let chan = match SecureChannel::responder(t, &our_key, &peer_pub).await {
        Ok(chan) => chan,
        Err(e) => {
            tracing::warn!("noise responder handshake failed: {e:#}");
            return;
        }
    };
    let mux = Arc::new(Mux::start(chan, false));
    // select! (not join!): when this client's mux tears down the accept side
    // returns, and cancelling the listen side closes this session's forward
    // listeners with it. join! would leave a disconnected client's listen side
    // accepting (and probing) against a dead mux forever, leaking one
    // forwarder per departed session.
    let res = tokio::select! {
        r = forward::run_listen_side(mux.clone(), forwards) => r.map(|()| "listen"),
        r = forward::run_accept_side(mux, policy) => r.map(|()| "accept"),
    };
    match res {
        Ok(side) => tracing::debug!("session ended ({side} side returned)"),
        Err(e) => tracing::warn!("forward side ended: {e:#}"),
    }
}

/// Log what the peer may dial here; an empty policy refuses every request,
/// which is correct for a side with nothing to expose but worth saying.
pub(crate) fn log_dial_policy(policy: &DialPolicy) {
    if policy.allowed().is_empty() {
        tracing::warn!("no --allow-dial: every peer-requested dial will be refused");
    }
    for ep in policy.allowed() {
        tracing::info!("  allow-dial: {}", ep.to_spec());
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
