//! One authenticated tunnel session, the same on both ends: the Noise
//! handshake under a deadline, the mux, and both directions of the forwarder.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};

use crate::forward::{self, DialPolicy, Forward};
use crate::mux::{self, Keepalive, Mux};
use crate::secure::SecureChannel;
use crate::transport::Transport;

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct SessionConfig {
    pub our_key: Vec<u8>,
    pub peer_pub: Vec<u8>,
    pub forwards: Vec<Forward>,
    pub policy: Arc<DialPolicy>,
    pub keepalive: Keepalive,
    pub handshake_timeout: Duration,
}

impl SessionConfig {
    pub fn new(
        our_key: Vec<u8>,
        peer_pub: Vec<u8>,
        forwards: Vec<Forward>,
        policy: Arc<DialPolicy>,
    ) -> Self {
        SessionConfig {
            our_key,
            peer_pub,
            forwards,
            policy,
            keepalive: Keepalive::default(),
            handshake_timeout: HANDSHAKE_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// Authenticate the peer over `t` and start the mux. A peer that does not
/// finish the handshake within `handshake_timeout` is dropped.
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
    let chan = tokio::time::timeout(cfg.handshake_timeout, handshake)
        .await
        .map_err(|_| {
            anyhow!(
                "noise handshake timed out after {:?}",
                cfg.handshake_timeout
            )
        })?
        .context("noise handshake")?;
    Ok(Arc::new(Mux::start(
        chan,
        role == Role::Initiator,
        cfg.keepalive,
    )))
}

/// Forward in both directions until the mux goes down, a forwarder side
/// fails, or `stop` resolves. On return the local listeners are closed and the
/// mux is down, so every relay still using it fails.
pub async fn run(mux: Arc<Mux>, cfg: &SessionConfig, stop: impl Future<Output = ()>) -> Result<()> {
    let res = tokio::select! {
        r = forward::run_listen_side(mux.clone(), cfg.forwards.clone()) => r.context("forward listen side"),
        r = forward::run_accept_side(mux.clone(), cfg.policy.clone()) => r.context("forward accept side"),
        () = stop => Ok(()),
    };
    mux.close();
    res
}
