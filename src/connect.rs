use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Result};

use crate::cli::{ConnectArgs, TransportKind};
use crate::config::{ms, Config};
use crate::forward::{DialPolicy, Forward};
use crate::keys;
use crate::session::{self, Role, SessionConfig};
use crate::transport::http::HttpClientTransport;
use crate::transport::ws::WsClientTransport;
use crate::transport::Transport;

pub async fn run(args: ConnectArgs) -> Result<()> {
    let tuning = Config::load(args.config.as_deref())?;
    let our_key = keys::load_secret(&args.our_key)?;
    let peer_pub = keys::load_public(&args.peer_pub)?;
    let forwards: Vec<Forward> = args
        .forwards
        .iter()
        .map(|s| Forward::parse(s))
        .collect::<Result<_>>()?;
    let policy = Arc::new(DialPolicy::parse(&args.allow_dial)?);
    crate::serve::log_dial_policy(&policy);
    let telemetry = tuning.telemetry.clone();
    let cfg = SessionConfig::new(our_key, peer_pub, forwards, policy, tuning);
    tokio::select! {
        r = dial_loop(&args, &cfg) => r,
        never = cfg.metrics.log_periodically(&telemetry) => match never {},
    }
}

/// Run sessions back to back, per `reconnect`.
async fn dial_loop(args: &ConnectArgs, cfg: &SessionConfig) -> Result<()> {
    let reconnect = &cfg.tuning.reconnect;
    if !reconnect.enabled {
        return run_session(args, cfg).await;
    }

    let min_backoff = ms(reconnect.backoff_initial_ms);
    let max_backoff = ms(reconnect.backoff_max_ms);
    let reset_after = ms(reconnect.backoff_reset_after_ms);
    let mut backoff = min_backoff;
    loop {
        let started = Instant::now();
        match run_session(args, cfg).await {
            Ok(()) => tracing::warn!("culvert connect: tunnel dropped"),
            Err(e) => tracing::warn!("culvert connect: session failed: {e:#}"),
        }
        // A session that lived a while earns a fresh backoff; a flapping or
        // unreachable server keeps doubling toward the cap.
        if started.elapsed() >= reset_after {
            backoff = min_backoff;
        }
        tracing::info!("culvert connect: reconnecting in {backoff:?}");
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(max_backoff);
    }
}

/// Dial the transport, run the Noise handshake, and forward until the tunnel
/// dies. Returns when the mux goes down (server gone or silent) or a side
/// errors.
async fn run_session(args: &ConnectArgs, cfg: &SessionConfig) -> Result<()> {
    let transport = dial(&args.url, args.transport, &cfg.tuning).await?;
    let selected = transport.name();
    tracing::info!(transport = selected, "culvert connect: transport selected");

    let mux = session::establish(transport, cfg, Role::Initiator).await?;

    tracing::info!(
        url = %args.url,
        transport = selected,
        forwards = cfg.forwards.len(),
        "culvert connect: tunnel established"
    );

    session::run(mux, cfg, std::future::pending()).await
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
