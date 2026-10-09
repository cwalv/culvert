//! One authenticated tunnel session, the same on both ends: the Noise
//! handshake under a deadline, the mux, and both directions of the forwarder.

use std::future::Future;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};

use crate::config::{ms, Config};
use crate::forward::{self, DialPolicy, Forward};
use crate::metrics::Metrics;
use crate::mux::{self, Mux};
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
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// Authenticate the peer over `t` and start the mux. A peer that does not
/// finish the handshake within `session.handshake_timeout_ms` is dropped.
pub async fn establish(t: Box<dyn Transport>, cfg: &SessionConfig, role: Role) -> Result<Arc<Mux>> {
    let handshake = async {
        match role {
            Role::Initiator => {
                SecureChannel::initiator(t, &cfg.our_key, &cfg.peer_pub, mux::HELLO).await
            }
            Role::Responder => {
                SecureChannel::responder(t, &cfg.our_key, &cfg.peer_pub, mux::HELLO).await
            }
        }
    };
    let limit = ms(cfg.tuning.session.handshake_timeout_ms);
    let chan = tokio::time::timeout(limit, handshake)
        .await
        .map_err(|_| anyhow!("noise handshake timed out after {limit:?}"))?
        .context("noise handshake")?;
    Ok(Arc::new(Mux::start(
        chan,
        role == Role::Initiator,
        cfg.tuning.mux,
    )))
}

/// Forward in both directions until the mux goes down, a forwarder side
/// fails, or `stop` resolves. On return the local listeners are closed and the
/// mux is down, so every relay still using it fails.
pub async fn run(mux: Arc<Mux>, cfg: &SessionConfig, stop: impl Future<Output = ()>) -> Result<()> {
    let res = tokio::select! {
        r = forward::run_listen_side(mux.clone(), cfg.forwards.clone(), &cfg.tuning, &cfg.metrics) => r.context("forward listen side"),
        r = forward::run_accept_side(mux.clone(), cfg.policy.clone(), cfg.metrics.clone()) => r.context("forward accept side"),
        () = stop => Ok(()),
    };
    mux.close();
    res
}
