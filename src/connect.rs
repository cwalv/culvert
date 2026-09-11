use std::sync::Arc;

use anyhow::{Context, Result};

use crate::cli::ConnectArgs;
use crate::forward::{self, Forward};
use crate::keys;
use crate::mux::Mux;
use crate::secure::SecureChannel;
use crate::transport::http::HttpClientTransport;

pub async fn run(args: ConnectArgs) -> Result<()> {
    let our_key = keys::load_secret(&args.our_key)?;
    let peer_pub = keys::load_public(&args.peer_pub)?;
    let forwards: Vec<Forward> = args
        .forwards
        .iter()
        .map(|s| Forward::parse(s))
        .collect::<Result<_>>()?;

    let transport = HttpClientTransport::connect(&args.url)
        .await
        .context("connect transport")?;
    let chan = SecureChannel::initiator(Box::new(transport), &our_key, &peer_pub)
        .await
        .context("noise initiator handshake")?;
    let mux = Arc::new(Mux::start(chan, true));

    tracing::info!(
        url = %args.url,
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
