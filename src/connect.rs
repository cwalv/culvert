use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Result};

use crate::cli::{ConnectArgs, TransportKind};
use crate::config::{ms, Config};
use crate::control::{self, ControlSocket};
use crate::events::{Cause, Lifecycle, Side};
use crate::forward::{BindFailed, DialPolicy, Forward};
use crate::keys;
use crate::mux::Down;
use crate::proto::{Bye, Cause as ProtoCause};
use crate::session::{self, Role, Session, SessionConfig, Shutdown, Throttle};
use crate::transport::http::HttpClientTransport;
use crate::transport::ws::WsClientTransport;
use crate::transport::Transport;

/// Run sessions until the dial loop ends or `shutdown` has ended the live
/// one (see [`session::shut_down`]).
pub async fn run(args: ConnectArgs, shutdown: Shutdown) -> Result<()> {
    let mut cfg = session_config(&args)?;
    cfg.shutdown = shutdown;
    let control = ControlSocket::bind(&cfg.tuning.control)?;
    keys::log_keys("connect", &cfg.our_key, &cfg.peer_pub);
    crate::serve::log_dial_policy(&cfg.policy);
    let telemetry = cfg.tuning.telemetry.clone();
    let otlp = cfg.tuning.events.otlp.clone();
    let work = async {
        let res = tokio::select! {
            r = dial_loop(&args.url, args.transport, &cfg) => r,
            never = cfg.metrics.log_periodically(&telemetry) => match never {},
            never = control::run(control, &cfg) => match never {},
        };
        cfg.listeners.release().await;
        res
    };
    cfg.events.exporting(&otlp, work).await
}

/// The session `connect` runs: its config file, keys and forwards, with the
/// flags that override config keys applied.
pub fn session_config(args: &ConnectArgs) -> Result<SessionConfig> {
    let mut tuning = Config::load(args.config.as_deref())?;
    tuning.session.take_over |= args.take_over;
    let our_key = keys::load_secret(&args.our_key)?;
    let peer_pub = keys::load_public(&args.peer_pub)?;
    let forwards: Vec<Forward> = args
        .forwards
        .iter()
        .map(|s| Forward::parse(s))
        .collect::<Result<_>>()?;
    let policy = Arc::new(DialPolicy::parse(&args.allow_dial)?);
    Ok(SessionConfig::new(
        our_key, peer_pub, forwards, policy, tuning,
    ))
}

/// Run sessions back to back, per `reconnect`. A refusal is logged once per
/// `session.refusal_log_interval_ms` while it repeats; a client taken over
/// waits `reconnect.bumped_backoff_ms` and stops asking to take over. Either
/// way another client is the main one, so this one releases its forward
/// listeners until it is admitted again. A forward that cannot be bound
/// ends the loop.
pub async fn dial_loop(url: &str, kind: TransportKind, cfg: &SessionConfig) -> Result<()> {
    let mut cfg = cfg.clone();
    let mut refusals = Throttle::new(ms(cfg.tuning.session.refusal_log_interval_ms));
    let reconnect = cfg.tuning.reconnect.clone();
    if !reconnect.enabled {
        return run_session(url, kind, &cfg, &mut refusals).await;
    }

    let min_backoff = ms(reconnect.backoff_initial_ms);
    let max_backoff = ms(reconnect.backoff_max_ms);
    let reset_after = ms(reconnect.backoff_reset_after_ms);
    let mut backoff = min_backoff;
    loop {
        let started = Instant::now();
        let res = run_session(url, kind, &cfg, &mut refusals).await;
        if cfg.shutdown.is_begun() {
            return Ok(());
        }
        if let Err(e) = &res {
            if e.chain().any(|c| c.is::<BindFailed>()) {
                return res;
            }
        }
        let bye = res.as_ref().err().and_then(|e| e.downcast_ref::<Bye>());
        let refused = bye.is_some_and(|bye| bye.cause == ProtoCause::Refused);
        match bye {
            Some(bye) if bye.cause == ProtoCause::Refused => {
                cfg.listeners.release().await;
                if let Some(held) = refusals.due() {
                    tracing::warn!(
                        cause = %bye.cause,
                        "culvert connect: the server refused this session: {}{}",
                        bye.reason,
                        session::held_note(held)
                    );
                }
            }
            Some(bye) if bye.cause == ProtoCause::TakenOver => {
                let wait = ms(reconnect.bumped_backoff_ms);
                tracing::warn!(
                    cause = %bye.cause,
                    "culvert connect: this session was {}; not reconnecting for {wait:?}",
                    bye.reason
                );
                if cfg.tuning.session.take_over {
                    cfg.tuning.session.take_over = false;
                    tracing::warn!(
                        "culvert connect: no longer taking over, since another client took over this one"
                    );
                }
                cfg.listeners.release().await;
                if !pause(wait, &cfg).await {
                    return Ok(());
                }
                backoff = min_backoff;
                continue;
            }
            _ => {}
        }
        // A session that lived a while earns a fresh backoff; a flapping or
        // unreachable server keeps doubling toward the cap.
        if started.elapsed() >= reset_after {
            backoff = min_backoff;
        }
        if refused {
            tracing::debug!("culvert connect: reconnecting in {backoff:?}");
        } else {
            tracing::info!("culvert connect: reconnecting in {backoff:?}");
        }
        if !pause(backoff, &cfg).await {
            return Ok(());
        }
        backoff = (backoff * 2).min(max_backoff);
    }
}

/// Waits `wait`; `false` if the shutdown began first.
async fn pause(wait: std::time::Duration, cfg: &SessionConfig) -> bool {
    tokio::select! {
        () = tokio::time::sleep(wait) => true,
        () = cfg.shutdown.begun() => false,
    }
}

/// Dial the transport, run the Noise handshake, and forward until the tunnel
/// dies; the error says why, a refusal or an end the server gave a reason
/// for holding its [`Bye`]. Every end but those is logged here. `Ok` once
/// the shutdown began.
async fn run_session(
    url: &str,
    kind: TransportKind,
    cfg: &SessionConfig,
    refusals: &mut Throttle,
) -> Result<()> {
    let Some((session, selected)) = open_session(url, kind, cfg).await? else {
        return Ok(());
    };
    refusals.reset();
    let id = session.scope().session().unwrap_or_default().to_string();
    tracing::info!(
        url = %url,
        transport = selected,
        forwards = cfg.forwards.len(),
        session = %id,
        "culvert connect: tunnel established"
    );

    let up = Instant::now();
    let res = session::run(session, cfg, cfg.role, std::future::pending()).await;
    if let Err(e) = &res {
        let lived = format!("{:.1}", up.elapsed().as_secs_f64());
        let cause = Cause::of_error(e, Cause::ForwardFailed);
        match e.downcast_ref::<Bye>() {
            Some(bye) if bye.cause == ProtoCause::TakenOver => {}
            Some(bye) if bye.cause == ProtoCause::Shutdown => tracing::info!(
                %cause,
                transport = selected,
                session = %id,
                lived_s = %lived,
                "culvert connect: session ended: {}",
                bye.reason
            ),
            Some(bye) => tracing::warn!(
                %cause,
                transport = selected,
                session = %id,
                lived_s = %lived,
                "culvert connect: session ended: {}",
                bye.reason
            ),
            None if e.downcast_ref::<Down>().is_some() => tracing::warn!(
                %cause,
                transport = selected,
                session = %id,
                lived_s = %lived,
                "culvert connect: tunnel dropped: {e:#}"
            ),
            None => tracing::warn!(
                %cause,
                transport = selected,
                session = %id,
                lived_s = %lived,
                "culvert connect: session failed: {e:#}"
            ),
        }
    }
    res
}

/// Dial the transport and run the Noise handshake: a session admitted by
/// the server, and the name of its transport. A failure is logged here
/// unless the server refused the session ([`Bye`]); `None` once the shutdown
/// began.
pub async fn open_session(
    url: &str,
    kind: TransportKind,
    cfg: &SessionConfig,
) -> Result<Option<(Session, &'static str)>> {
    let dialed = tokio::select! {
        dialed = dial(url, kind, &cfg.tuning) => dialed,
        () = cfg.shutdown.begun() => return Ok(None),
    };
    let transport = match dialed {
        Ok(t) => t,
        Err(e) => {
            let requested = match kind {
                TransportKind::Ws => Some("ws"),
                TransportKind::Sse => Some("sse"),
                TransportKind::Auto => None,
            };
            let mut life = Lifecycle::new(&cfg.events, Side::Client, requested, Some(url));
            life.set_instance(Some(cfg.instance.clone()));
            life.set_role(cfg.role);
            life.down(Cause::SetupFailed, Some(format!("{e:#}")), None, None);
            tracing::warn!(cause = %Cause::SetupFailed, "culvert connect: session failed: {e:#}");
            return Err(e);
        }
    };
    let selected = transport.name();
    tracing::debug!(transport = selected, "culvert connect: transport selected");

    let established = tokio::select! {
        established = session::establish(transport, cfg, Role::Initiator) => established,
        () = cfg.shutdown.begun() => return Ok(None),
    };
    match established {
        Ok(session) => Ok(Some((session, selected))),
        Err(e) => {
            if e.downcast_ref::<Bye>().is_none() {
                tracing::warn!(
                    cause = %Cause::of_error(&e, Cause::HandshakeFailed),
                    transport = selected,
                    "culvert connect: session failed: {e:#}"
                );
            }
            Err(e)
        }
    }
}

/// Set up the transport `kind` to `url`. `Auto` tries ws and falls back to
/// sse when ws fails or misses `transport.setup_timeout_ms`.
pub async fn dial(url: &str, kind: TransportKind, cfg: &Config) -> Result<Box<dyn Transport>> {
    let ws = async {
        anyhow::Ok(Box::new(WsClientTransport::connect(url, cfg).await?) as Box<dyn Transport>)
    };
    let sse = async {
        anyhow::Ok(Box::new(HttpClientTransport::connect(url, cfg).await?) as Box<dyn Transport>)
    };
    match kind {
        TransportKind::Ws => ws.await.map_err(|e| e.context("connect ws transport")),
        TransportKind::Sse => sse.await.map_err(|e| e.context("connect sse transport")),
        TransportKind::Auto => match ws.await {
            Ok(t) => Ok(t),
            Err(e) => {
                tracing::info!("ws transport unavailable ({e:#}); falling back to sse/poll");
                sse.await
                    .map_err(|e| anyhow!("both ws and sse/poll transports failed: {e:#}"))
            }
        },
    }
}
