use anyhow::Result;

use crate::cli::ConnectArgs;
use crate::forward::Forward;
use crate::keys;

pub async fn run(args: ConnectArgs) -> Result<()> {
    let _our = keys::load_secret(&args.our_key)?;
    let _peer = keys::load_public(&args.peer_pub)?;
    let forwards: Vec<Forward> = args
        .forwards
        .iter()
        .map(|s| Forward::parse(s))
        .collect::<Result<_>>()?;

    tracing::info!(
        url = %args.url,
        forwards = forwards.len(),
        "culvert connect: configuration valid"
    );
    tracing::info!(
        "will honor https_proxy/http_proxy and the cell CA bundle from the environment at dial time (M2)"
    );
    tracing::warn!(
        "transport/mux/forwarder not yet wired (milestone M2+); the Noise secure-channel core is in place and tested"
    );
    Ok(())
}
