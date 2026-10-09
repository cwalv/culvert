//! One authenticated tunnel session, the same on both ends: the Noise
//! handshake under a deadline, the mux, and both directions of the forwarder.

use std::future::Future;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};

use crate::config::{ms, Config};
use crate::forward::{self, DialPolicy, Forward};
use crate::hello::{Hello, PeerLog};
use crate::metrics::Metrics;
use crate::mux::Mux;
use crate::secure::SecureChannel;
use crate::transport::Transport;

#[derive(Clone)]
pub struct SessionConfig {
    pub our_key: Vec<u8>,
    pub peer_pub: Vec<u8>,
    pub forwards: Vec<Forward>,
    pub policy: Arc<DialPolicy>,
    pub tuning: Config,
    pub metrics: Arc<Metrics>,
    pub peer_log: Arc<PeerLog>,
}

impl SessionConfig {
    pub fn new(
        our_key: Vec<u8>,
        peer_pub: Vec<u8>,
        forwards: Vec<Forward>,
        policy: Arc<DialPolicy>,
        tuning: Config,
    ) -> Self {
        SessionConfig {
            our_key,
            peer_pub,
            forwards,
            policy,
            tuning,
            metrics: Arc::default(),
            peer_log: Arc::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// Authenticate the peer over `t`, refuse it if it speaks another protocol,
/// and start the mux. A peer that does not finish the handshake within
/// `session.handshake_timeout_ms` is dropped.
pub async fn establish(t: Box<dyn Transport>, cfg: &SessionConfig, role: Role) -> Result<Arc<Mux>> {
    let mux_cfg = cfg.tuning.mux_for(t.name());
    let ours = Hello::ours(t.name(), mux_cfg.receive_window_bytes).encode();
    let handshake = async {
        match role {
            Role::Initiator => {
                SecureChannel::initiator(t, &cfg.our_key, &cfg.peer_pub, &ours).await
            }
            Role::Responder => {
                SecureChannel::responder(t, &cfg.our_key, &cfg.peer_pub, &ours).await
            }
        }
    };
    let limit = ms(cfg.tuning.session.handshake_timeout_ms);
    let mut chan = tokio::time::timeout(limit, handshake)
        .await
        .map_err(|_| anyhow!("noise handshake timed out after {limit:?}"))?
        .context("noise handshake")?;
    let peer = match Hello::decode(chan.peer_hello()) {
        Ok(peer) => peer,
        Err(refusal) => {
            if role == Role::Initiator {
                // The responder reads our protocol only in message 3: let it,
                // so it can log the refusal too, until it hangs up or speaks.
                let _ = tokio::time::timeout(limit, chan.recv()).await;
            }
            return Err(refusal);
        }
    };
    cfg.peer_log.note(&peer);
    Ok(Arc::new(Mux::start(
        chan,
        role == Role::Initiator,
        mux_cfg,
        peer.mux_peer(),
    )))
}

/// Forward in both directions until the mux goes down, a forwarder side
/// fails, or `stop` resolves. On return the local listeners are closed and the
/// mux is down, so every relay still using it fails.
pub async fn run(mux: Arc<Mux>, cfg: &SessionConfig, stop: impl Future<Output = ()>) -> Result<()> {
    let res = tokio::select! {
        r = forward::run_listen_side(mux.clone(), cfg.forwards.clone(), &cfg.tuning, &cfg.metrics) => r.context("forward listen side"),
        r = forward::run_accept_side(mux.clone(), cfg.policy.clone(), cfg.metrics.clone(), &cfg.tuning.forward) => r.context("forward accept side"),
        () = stop => Ok(()),
    };
    mux.close();
    res
}
