use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Result};

use crate::cli::{ConnectArgs, TransportKind};
use crate::config::{ms, Config};
use crate::forward::{DialPolicy, Forward};
use crate::keys;
use crate::proto::{Bye, Cause};
use crate::session::{self, Role, SessionConfig, Throttle};
use crate::transport::http::HttpClientTransport;
use crate::transport::ws::WsClientTransport;
use crate::transport::Transport;

pub async fn run(args: ConnectArgs) -> Result<()> {
    let cfg = session_config(&args)?;
    crate::serve::log_dial_policy(&cfg.policy);
    let telemetry = cfg.tuning.telemetry.clone();
    tokio::select! {
        r = dial_loop(&args.url, args.transport, &cfg) => r,
        never = cfg.metrics.log_periodically(&telemetry) => match never {},
    }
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
/// waits `reconnect.bumped_backoff_ms` and stops asking to take over.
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
        let bye = res.as_ref().err().and_then(|e| e.downcast_ref::<Bye>());
        let refused = bye.is_some_and(|bye| bye.cause == Cause::Refused);
        match (bye, &res) {
            (Some(bye), _) if bye.cause == Cause::Refused => {
                if let Some(held) = refusals.due() {
                    tracing::warn!(
                        cause = %bye.cause,
                        "culvert connect: the server refused this session: {}{}",
                        bye.reason,
                        session::held_note(held)
                    );
                }
            }
            (Some(bye), _) if bye.cause == Cause::TakenOver => {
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
                tokio::time::sleep(wait).await;
                backoff = min_backoff;
                continue;
            }
            (Some(bye), _) => {
                tracing::warn!(cause = %bye.cause, "culvert connect: session ended: {}", bye.reason)
            }
            (None, Ok(())) => tracing::warn!("culvert connect: tunnel dropped"),
            (None, Err(e)) => tracing::warn!("culvert connect: session failed: {e:#}"),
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
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(max_backoff);
    }
}

/// Dial the transport, run the Noise handshake, and forward until the tunnel
/// dies. Returns when the mux goes down (server gone or silent) or a side
/// errors; a refusal or an end the server gave a reason for is an error
/// holding its [`Bye`].
async fn run_session(
    url: &str,
    kind: TransportKind,
    cfg: &SessionConfig,
    refusals: &mut Throttle,
) -> Result<()> {
    let transport = dial(url, kind, &cfg.tuning).await?;
    let selected = transport.name();
    tracing::debug!(transport = selected, "culvert connect: transport selected");

    let mux = session::establish(transport, cfg, Role::Initiator).await?;
    refusals.reset();

    tracing::info!(
        url = %url,
        transport = selected,
        forwards = cfg.forwards.len(),
        "culvert connect: tunnel established"
    );

    session::run(mux, cfg, cfg.role, std::future::pending()).await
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
