use std::convert::Infallible;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::body::Bytes;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::Router;
use futures::stream::{self, Stream, StreamExt};

use crate::cli::ServeArgs;
use crate::forward::Forward;
use crate::keys;

pub async fn run(args: ServeArgs) -> Result<()> {
    // Validate keys and forwards up front so misconfiguration fails fast.
    let _our = keys::load_secret(&args.our_key)?;
    let _peer = keys::load_public(&args.peer_pub)?;
    let forwards: Vec<Forward> = args
        .forwards
        .iter()
        .map(|s| Forward::parse(s))
        .collect::<Result<_>>()?;

    let base = normalize_base(&args.base_path);
    let app = build_router(&base);

    let listener = tokio::net::TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("bind {}", args.listen))?;

    let shown_base = if base.is_empty() { "/" } else { base.as_str() };
    tracing::info!(
        listen = %args.listen,
        base = %shown_base,
        forwards = forwards.len(),
        "culvert serve: HTTP transport listening (M2: /healthz + /poll + /push; noise+mux next)"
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

fn build_router(base: &str) -> Router {
    let routes = Router::new()
        .route("/healthz", get(healthz))
        .route("/poll", get(poll))
        .route("/push", post(push));
    if base.is_empty() {
        routes
    } else {
        Router::new().nest(base, routes)
    }
}

async fn healthz() -> &'static str {
    "culvert ok\n"
}

/// A held SSE stream: one hello event, then keepalive comments every 8s (under
/// the ~10s egress-proxy silence cutoff). Curl this through nginx to confirm the
/// path is unbuffered — you should see `culvert-online` immediately and a `:ka`
/// comment every 8s, not a silent hang.
async fn poll() -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let hello = stream::once(async {
        Ok(Event::default().event("culvert").data("culvert-online"))
    });
    let body = hello.chain(stream::pending::<Result<Event, Infallible>>());
    Sse::new(body).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(8))
            .text("ka"),
    )
}

async fn push(body: Bytes) -> String {
    format!("received {} bytes\n", body.len())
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
