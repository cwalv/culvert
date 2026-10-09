use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use anyhow::{Context, Result};
use axum::routing::get;
use axum::serve::ListenerExt;
use axum::{Json, Router};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex as AsyncMutex};

use crate::cli::ServeArgs;
use crate::config::{ms, Config, TransportConfig};
use crate::control::{self, ControlSocket};
use crate::events::Cause;
use crate::forward::{DialPolicy, Forward};
use crate::hello::{Ask, SessionRole};
use crate::mux::Mux;
use crate::proto::{Admitted, Bye, Cause as ProtoCause};
use crate::session::{self, Role, SessionConfig, Shutdown, Throttle};
use crate::transport::http::{transport_router, ServerTransport};
use crate::transport::ws::{ws_router, WsServerTransport};
use crate::transport::Transport;
use crate::{hello, keys};

/// Serve until `shutdown` begins, then end every session (see
/// [`session::shut_down`]) and return.
pub async fn run(args: ServeArgs, shutdown: Shutdown) -> Result<()> {
    // Validate config, keys and forwards up front so misconfiguration fails fast.
    let tuning = Config::load(args.config.as_deref())?;
    let control = ControlSocket::bind(&tuning.control)?;
    let our_key = keys::load_secret(&args.our_key)?;
    let peer_pub = keys::load_public(&args.peer_pub)?;
    let forwards: Vec<Forward> = args
        .forwards
        .iter()
        .map(|s| Forward::parse(s))
        .collect::<Result<_>>()?;
    let policy = Arc::new(DialPolicy::parse(&args.allow_dial)?);
    keys::log_keys("serve", &our_key, &peer_pub);

    let base = normalize_base(&args.base_path);
    let telemetry = tuning.telemetry.clone();
    let otlp = tuning.events.otlp.clone();
    let link = tuning.transport.clone();
    let mut cfg = SessionConfig::new(our_key, peer_pub, forwards.clone(), policy.clone(), tuning);
    cfg.shutdown = shutdown.clone();
    let metrics = cfg.metrics.clone();
    let events = cfg.events.clone();
    let listeners = cfg.listeners.clone();
    let stopping = cfg.tuning.session.clone();
    let desk = cfg.clone();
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

    let work = async {
        // Kept serving until the sessions have ended: an sse session's pushes
        // and polls, its drain and its Bye included, each need a request.
        let serving = listen(listener, app, &link);
        tokio::pin!(serving);
        let control = control::run(control, &desk);
        tokio::pin!(control);
        tokio::select! {
            r = &mut serving => return r.context("axum serve"),
            never = metrics.log_periodically(&telemetry) => match never {},
            never = &mut control => match never {},
            () = shutdown.begun() => {}
        }
        // Each session bounds its own drain and flush; this bounds a session
        // still in its handshake.
        let bound = ms(stopping.shutdown_drain_ms + 2 * stopping.shutdown_flush_ms);
        tokio::select! {
            r = tokio::time::timeout(bound, shutdown.finished()) => if r.is_err() {
                tracing::warn!("culvert serve: sessions still running after {bound:?}; exiting");
            },
            r = &mut serving => r.context("axum serve")?,
            never = &mut control => match never {},
        }
        listeners.release().await;
        Ok(())
    };
    events.exporting(&otlp, work).await
}

/// Serves `app` on `listener`, each accepted socket set up per `cfg`.
pub async fn listen(listener: TcpListener, app: Router, cfg: &TransportConfig) -> io::Result<()> {
    let nodelay = cfg.tcp_nodelay;
    let listener = listener.tap_io(move |tcp: &mut TcpStream| {
        if let Err(e) = tcp.set_nodelay(nodelay) {
            tracing::warn!("set TCP_NODELAY on an accepted socket: {e}");
        }
    });
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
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
    let slot = Arc::new(Slot::default());
    let handler: Arc<SessionHandler> = Arc::new(move |t: Box<dyn Transport>| {
        let cfg = cfg.clone();
        let slot = slot.clone();
        Box::pin(async move { handle_session(t, &cfg, &slot).await })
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

/// The pinned peer's one main session, which owns the forwards.
#[derive(Default)]
struct Slot(AsyncMutex<Option<Incumbent>>);

struct Incumbent {
    from: String,
    since: SystemTime,
    instance: Option<String>,
    mux: Arc<Mux>,
    end: oneshot::Sender<Bye>,
    refusals: Throttle,
}

/// What becomes of a new main session from `from` asking `ask`: admitted,
/// with what the session it replaces is told, or refused.
fn judge(
    incumbent: Option<&Incumbent>,
    ask: &Ask,
    from: &str,
    cfg: &Config,
) -> Result<Option<Bye>, Bye> {
    let Some(inc) = incumbent.filter(|inc| !inc.mux.is_down()) else {
        return Ok(None);
    };
    let heard = inc.mux.heard_ago();
    let bye = |cause, reason| Bye { cause, reason };
    if ask.instance.is_some() && ask.instance == inc.instance {
        return Ok(Some(bye(
            ProtoCause::Superseded,
            format!("superseded by a reconnect of the same client from {from}"),
        )));
    }
    if heard >= ms(cfg.mux.dead_peer_timeout_ms) {
        return Ok(Some(bye(
            ProtoCause::Superseded,
            format!(
                "not heard from for {} s; superseded by {from}",
                heard.as_secs()
            ),
        )));
    }
    if ask.take_over {
        return Ok(Some(bye(
            ProtoCause::TakenOver,
            format!("taken over by {from}"),
        )));
    }
    Err(bye(
        ProtoCause::Refused,
        format!(
            "a session for this key is live from {} since {}, last heard {} s ago; \
             not taking over (use --take-over)",
            inc.from,
            httpdate::fmt_http_date(inc.since),
            heard.as_secs()
        ),
    ))
}

/// One client session; runs identically whether the transport underneath is
/// `/poll`+`/push` or `/ws`.
async fn handle_session(t: Box<dyn Transport>, cfg: &SessionConfig, slot: &Slot) {
    let _running = cfg.shutdown.running();
    let from = t.remote().unwrap_or("an unknown address").to_string();
    let transport = t.name();
    let mut session = match session::open(t, cfg, Role::Responder).await {
        Ok(session) => session,
        Err(e) => {
            tracing::warn!(
                cause = %Cause::of_error(&e, Cause::HandshakeFailed),
                transport,
                "session from {from} rejected: {e:#}"
            );
            return;
        }
    };
    let mux = session.mux.clone();
    let id = session.scope().session().unwrap_or_default().to_string();
    let ask = session.peer.ask();
    let admission = session.peer.admission();
    if ask.role == SessionRole::Side {
        if admission {
            mux.admit(Admitted { replaced: None });
        }
        session.up();
        tracing::info!(session = %id, transport, "side session from {from} established");
        let up = Instant::now();
        let res = session::run(session, cfg, SessionRole::Side, std::future::pending()).await;
        log_end(
            &format!("side session from {from}"),
            &id,
            transport,
            up,
            res,
        );
        return;
    }
    let (end_tx, end_rx) = oneshot::channel::<Bye>();
    let replaced = {
        let mut slot = slot.0.lock().await;
        match judge(slot.as_ref(), &ask, &from, &cfg.tuning) {
            Err(bye) => {
                let inc = slot.as_mut().expect("only a live session refuses");
                if let Some(held) = inc.refusals.due() {
                    tracing::warn!(
                        cause = %bye.cause,
                        "refusing a second main session from {from}: {}{}",
                        bye.reason,
                        session::held_note(held)
                    );
                }
                drop(slot);
                if admission {
                    say_bye(&mux, bye.clone(), cfg).await;
                }
                session.refuse(&bye);
                return;
            }
            Ok(replaced) => {
                if let Some(prev) = slot.take() {
                    if let Some(bye) = &replaced {
                        match bye.cause {
                            ProtoCause::TakenOver => tracing::warn!(
                                cause = %bye.cause,
                                "the session from {} is {}",
                                prev.from,
                                bye.reason
                            ),
                            _ => tracing::info!(
                                cause = %bye.cause,
                                "the session from {}: {}",
                                prev.from,
                                bye.reason
                            ),
                        }
                        let _ = prev.end.send(bye.clone());
                    }
                }
                *slot = Some(Incumbent {
                    from: from.clone(),
                    since: SystemTime::now(),
                    instance: ask.instance.clone(),
                    mux: mux.clone(),
                    end: end_tx,
                    refusals: Throttle::new(ms(cfg.tuning.session.refusal_log_interval_ms)),
                });
                replaced
            }
        }
    };
    if admission {
        mux.admit(Admitted { replaced });
    }
    session.up();
    tracing::info!(session = %id, transport, "session from {from} established");
    let up = Instant::now();
    let mut ended_by = None;
    let mut shutting_down = false;
    let stop = async {
        tokio::select! {
            ended = end_rx => ended_by = ended.ok(),
            () = cfg.shutdown.begun() => shutting_down = true,
        }
    };
    let res = session::forward(&session, cfg, SessionRole::Main, stop).await;
    if shutting_down {
        let bye = session::shut_down(session, cfg).await;
        log_end(
            &format!("session from {from}"),
            &id,
            transport,
            up,
            Err(bye.into()),
        );
        return;
    }
    if let (Some(bye), true) = (&ended_by, admission) {
        say_bye(&mux, bye.clone(), cfg).await;
    }
    let res = session::end(session, res, ended_by.clone());
    let res = match ended_by {
        Some(bye) => Err(bye.into()),
        None => res,
    };
    log_end(&format!("session from {from}"), &id, transport, up, res);
}

/// Tells the peer why its session ends, waiting at most
/// `session.takeover_timeout_ms` for that to leave.
async fn say_bye(mux: &Mux, bye: Bye, cfg: &SessionConfig) {
    mux.finish(Some(bye));
    let limit = ms(cfg.tuning.session.takeover_timeout_ms);
    let _ = tokio::time::timeout(limit, mux.closed()).await;
}

/// The operator's line for a session that ran: how long, and why it ended;
/// at INFO unless the cause points at a fault.
fn log_end(what: &str, id: &str, transport: &str, up: Instant, res: Result<()>) {
    let lived = format!("{:.1}", up.elapsed().as_secs_f64());
    let Err(e) = res else {
        tracing::info!(session = %id, transport, lived_s = %lived, "{what} ended");
        return;
    };
    let cause = Cause::of_error(&e, Cause::ForwardFailed);
    if cause.needs_attention() {
        tracing::warn!(session = %id, transport, %cause, lived_s = %lived, "{what} ended: {e:#}");
    } else {
        tracing::info!(session = %id, transport, %cause, lived_s = %lived, "{what} ended: {e:#}");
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
