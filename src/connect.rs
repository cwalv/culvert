use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::cli::{ConnectArgs, TransportKind};
use crate::forward::{self, DialPolicy, Forward};
use crate::keys;
use crate::mux::Mux;
use crate::secure::SecureChannel;
use crate::transport::http::HttpClientTransport;
use crate::transport::ws::WsClientTransport;
use crate::transport::Transport;

/// Reconnection is on by default (`connect` is a daemon: a server-leg restart
/// must be a blip, not a permanent strand); `CULVERT_RECONNECT=0` makes the
/// process single-shot instead.
fn reconnect_enabled() -> bool {
    std::env::var("CULVERT_RECONNECT")
        .map(|v| v != "0")
        .unwrap_or(true)
}

pub async fn run(args: ConnectArgs) -> Result<()> {
    let our_key = keys::load_secret(&args.our_key)?;
    let peer_pub = keys::load_public(&args.peer_pub)?;
    let forwards: Vec<Forward> = args
        .forwards
        .iter()
        .map(|s| Forward::parse(s))
        .collect::<Result<_>>()?;
    let policy = Arc::new(DialPolicy::parse(&args.allow_dial)?);
    crate::serve::log_dial_policy(&policy);

    if !reconnect_enabled() {
        return run_session(&args, &our_key, &peer_pub, forwards, policy).await;
    }

    let min_backoff = Duration::from_millis(500);
    let max_backoff = Duration::from_secs(30);
    let mut backoff = min_backoff;
    loop {
        let started = Instant::now();
        match run_session(&args, &our_key, &peer_pub, forwards.clone(), policy.clone()).await {
            Ok(()) => tracing::warn!("culvert connect: tunnel dropped"),
            Err(e) => tracing::warn!("culvert connect: session failed: {e:#}"),
        }
        // A session that lived a while earns a fresh backoff; a flapping or
        // unreachable server keeps doubling toward the cap.
        if started.elapsed() >= Duration::from_secs(10) {
            backoff = min_backoff;
        }
        tracing::info!("culvert connect: reconnecting in {backoff:?}");
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(max_backoff);
    }
}

/// Dial the transport, run the Noise handshake, and forward until the tunnel
/// dies. Returns when the mux tears down (server gone) or a side errors.
async fn run_session(
    args: &ConnectArgs,
    our_key: &[u8],
    peer_pub: &[u8],
    forwards: Vec<Forward>,
    policy: Arc<DialPolicy>,
) -> Result<()> {
    let (transport, selected): (Box<dyn Transport>, &str) = match args.transport {
        TransportKind::Ws => (
            Box::new(
                WsClientTransport::connect(&args.url)
                    .await
                    .context("connect ws transport")?,
            ),
            "ws",
        ),
        TransportKind::Sse => (
            Box::new(
                HttpClientTransport::connect(&args.url)
                    .await
                    .context("connect sse transport")?,
            ),
            "sse",
        ),
        TransportKind::Auto => match WsClientTransport::connect(&args.url).await {
            Ok(t) => (Box::new(t), "ws"),
            Err(e) => {
                tracing::info!("ws transport unavailable ({e:#}); falling back to sse/poll");
                match HttpClientTransport::connect(&args.url).await {
                    Ok(t) => (Box::new(t), "sse"),
                    Err(e) => bail!("both ws and sse/poll transports failed: {e:#}"),
                }
            }
        },
    };
    tracing::info!(transport = selected, "culvert connect: transport selected");

    let chan = SecureChannel::initiator(transport, our_key, peer_pub)
        .await
        .context("noise initiator handshake")?;
    let mux = Arc::new(Mux::start(chan, true));

    tracing::info!(
        url = %args.url,
        transport = selected,
        forwards = forwards.len(),
        "culvert connect: tunnel established"
    );

    // select! (not join!): the accept side returns when the mux tears down —
    // that ends the whole session, cancelling the listen side (its JoinSet
    // aborts the accept loops and probes, closing the local listeners) so the
    // reconnect loop can re-dial and rebind cleanly.
    tokio::select! {
        r = forward::run_accept_side(mux.clone(), policy) => r.context("forward accept side"),
        r = forward::run_listen_side(mux.clone(), forwards) => r.context("forward listen side"),
    }
}
