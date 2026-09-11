use anyhow::Result;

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

    tracing::info!(
        listen = %args.listen,
        base_path = %args.base_path,
        forwards = forwards.len(),
        "culvert serve: configuration valid"
    );
    for f in &forwards {
        tracing::info!("  forward: listen {:?} => peer dials {:?}", f.listen, f.dial_on_peer);
    }
    tracing::warn!(
        "transport/mux/forwarder not yet wired (milestone M2+); the Noise secure-channel core is in place and tested"
    );
    Ok(())
}
