use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::routing::get;
use axum::serve::ListenerExt;
use axum::{Json, Router};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex as AsyncMutex};

use crate::cli::ServeArgs;
use crate::config::{ms, Config, TransportConfig};
use crate::forward::{DialPolicy, Forward};
use crate::session::{self, Role, SessionConfig};
use crate::transport::http::{transport_router, ServerTransport};
use crate::transport::ws::{ws_router, WsServerTransport};
use crate::transport::Transport;
use crate::{hello, keys};

pub async fn run(args: ServeArgs) -> Result<()> {
    // Validate config, keys and forwards up front so misconfiguration fails fast.
    let tuning = Config::load(args.config.as_deref())?;
    let our_key = keys::load_secret(&args.our_key)?;
    let peer_pub = keys::load_public(&args.peer_pub)?;
    let forwards: Vec<Forward> = args
        .forwards
        .iter()
        .map(|s| Forward::parse(s))
        .collect::<Result<_>>()?;
    let policy = Arc::new(DialPolicy::parse(&args.allow_dial)?);

    let base = normalize_base(&args.base_path);
    let telemetry = tuning.telemetry.clone();
    let link = tuning.transport.clone();
    let cfg = SessionConfig::new(our_key, peer_pub, forwards.clone(), policy.clone(), tuning);
    let metrics = cfg.metrics.clone();
    let app = router(&base, cfg);

    let listener = TcpListener::bind(&args.listen)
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

    tokio::select! {
        r = listen(listener, app, &link) => r.context("axum serve"),
        never = metrics.log_periodically(&telemetry) => match never {},
    }
}

/// Serves `app` on `listener`, each accepted socket set up per `cfg`.
pub async fn listen(listener: TcpListener, app: Router, cfg: &TransportConfig) -> io::Result<()> {
    let nodelay = cfg.tcp_nodelay;
    let listener = listener.tap_io(move |tcp: &mut TcpStream| {
        if let Err(e) = tcp.set_nodelay(nodelay) {
            tracing::warn!("set TCP_NODELAY on an accepted socket: {e}");
        }
    });
    axum::serve(listener, app).await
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

/// The server's routes (`/poll`, `/push`, `/ws`, `/healthz`, `/version`)
/// under `base`.
pub fn router(base: &str, cfg: SessionConfig) -> Router {
    let tuning = cfg.tuning.clone();
    let cfg = Arc::new(cfg);
    let current = Arc::new(Current::default());
    let handler: Arc<SessionHandler> = Arc::new(move |t: Box<dyn Transport>| {
        let cfg = cfg.clone();
        let current = current.clone();
        Box::pin(async move { handle_session(t, &cfg, &current).await })
    });

    let poll_handler = {
        let handler = handler.clone();
        move |t: ServerTransport| (handler)(Box::new(t))
    };
    let ws_handler = {
        let handler = handler.clone();
        move |t: WsServerTransport| (handler)(Box::new(t))
    };

    let routes = transport_router(&tuning, poll_handler)
        .merge(ws_router(&tuning, ws_handler))
        .route("/healthz", get(healthz))
        .route("/version", get(version));
    if base.is_empty() {
        routes
    } else {
        Router::new().nest(base, routes)
    }
}

/// The pinned peer's live session. Every authenticated session is that one
/// peer, so a new one supersedes the last: it stops the previous session and
/// waits for it to release its listeners before binding its own.
#[derive(Default)]
struct Current(AsyncMutex<Option<Active>>);

struct Active {
    stop: oneshot::Sender<()>,
    released: oneshot::Receiver<()>,
}

/// One client session; runs identically whether the transport underneath is
/// `/poll`+`/push` or `/ws`.
async fn handle_session(t: Box<dyn Transport>, cfg: &SessionConfig, current: &Current) {
    let mux = match session::establish(t, cfg, Role::Responder).await {
        Ok(mux) => mux,
        Err(e) => {
            tracing::warn!("session rejected: {e:#}");
            return;
        }
    };
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let (released_tx, released_rx) = oneshot::channel::<()>();
    {
        let mut slot = current.0.lock().await;
        let next = Active {
            stop: stop_tx,
            released: released_rx,
        };
        if let Some(prev) = slot.replace(next) {
            if prev.stop.send(()).is_ok() {
                tracing::info!("peer reconnected: ending its previous session");
            }
            let takeover = ms(cfg.tuning.session.takeover_timeout_ms);
            if tokio::time::timeout(takeover, prev.released).await.is_err() {
                tracing::warn!("previous session did not release within {takeover:?}");
            }
        }
    }
    tracing::info!("session established");
    let stop = async {
        let _ = stop_rx.await;
    };
    match session::run(mux, cfg, stop).await {
        Ok(()) => tracing::info!("session ended"),
        Err(e) => tracing::warn!("session ended: {e:#}"),
    }
    drop(released_tx);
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

async fn version() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "build": hello::BUILD,
        "protocol": hello::PROTOCOL,
    }))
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
