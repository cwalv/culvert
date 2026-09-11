use std::sync::Arc;

use anyhow::{bail, Context, Result};

use crate::cli::{ConnectArgs, TransportKind};
use crate::forward::{self, Forward};
use crate::keys;
use crate::mux::Mux;
use crate::secure::SecureChannel;
use crate::transport::http::HttpClientTransport;
use crate::transport::ws::WsClientTransport;
use crate::transport::Transport;

pub async fn run(args: ConnectArgs) -> Result<()> {
    let our_key = keys::load_secret(&args.our_key)?;
    let peer_pub = keys::load_public(&args.peer_pub)?;
    let forwards: Vec<Forward> = args
        .forwards
        .iter()
        .map(|s| Forward::parse(s))
        .collect::<Result<_>>()?;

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

    let chan = SecureChannel::initiator(transport, &our_key, &peer_pub)
        .await
        .context("noise initiator handshake")?;
    let mux = Arc::new(Mux::start(chan, true));

    tracing::info!(
        url = %args.url,
        transport = selected,
        forwards = forwards.len(),
        "culvert connect: tunnel established"
    );

    let listen_side = forward::run_listen_side(mux.clone(), forwards);
    let accept_side = forward::run_accept_side(mux);
    let (listen_res, accept_res) = tokio::join!(listen_side, accept_side);
    listen_res.context("forward listen side")?;
    accept_res.context("forward accept side")?;
    Ok(())
}
