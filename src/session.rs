//! One authenticated tunnel session, the same on both ends: the Noise
//! handshake under a deadline, the mux, and both directions of the forwarder.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};

use crate::config::{ms, Config};
use crate::forward::{self, DialPolicy, Forward};
use crate::hello::{Ask, Hello, PeerLog, SessionRole};
use crate::metrics::Metrics;
use crate::mux::Mux;
use crate::proto::{Admitted, Cause};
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
    /// Client only: the kind of session this client asks for.
    pub role: SessionRole,
    /// Client only: names this client to the server, the same across its
    /// reconnects, so the server can tell its own reconnect from another
    /// client.
    pub instance: String,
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
            role: SessionRole::Main,
            instance: uuid::Uuid::new_v4().simple().to_string(),
        }
    }

    fn ask(&self) -> Ask {
        Ask {
            role: self.role,
            instance: Some(self.instance.clone()),
            take_over: self.tuning.session.take_over,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// [`open`], the responder admitting the session at once: a session ready
/// to [`run`].
pub async fn establish(t: Box<dyn Transport>, cfg: &SessionConfig, role: Role) -> Result<Arc<Mux>> {
    let (mux, peer) = open(t, cfg, role).await?;
    if role == Role::Responder && peer.admission() {
        mux.admit(Admitted { replaced: None });
    }
    Ok(mux)
}

/// Authenticate the peer over `t`, refuse it if it speaks another protocol,
/// and start the mux. A peer that does not finish the handshake within
/// `session.handshake_timeout_ms` is dropped. The initiator, against a server
/// that takes part in admission, returns only once admitted, waiting as long
/// again for the verdict; a refusal is an
/// error holding the server's [`crate::proto::Bye`]. The responder owes a
/// peer that takes part in admission its verdict.
pub async fn open(
    t: Box<dyn Transport>,
    cfg: &SessionConfig,
    role: Role,
) -> Result<(Arc<Mux>, Hello)> {
    let mux_cfg = cfg.tuning.mux_for(t.name());
    let ask = (role == Role::Initiator).then(|| cfg.ask());
    let ours = Hello::ours(t.name(), mux_cfg.receive_window_bytes, ask.as_ref()).encode();
    let handshake = async {
        match role {
            Role::Initiator => {
                let half = SecureChannel::initiate(t, &cfg.our_key, &cfg.peer_pub).await?;
                // A server without admission would make a side session its
                // main one, ending the live main session: stop before message
                // 3, which is what would establish it.
                if cfg.role == SessionRole::Side {
                    if let Ok(server) = Hello::decode(half.peer_hello()) {
                        if !server.admission() {
                            return Err(anyhow!(
                                "the server (build {}) predates side sessions; upgrade it",
                                server
                                    .record
                                    .map_or(crate::hello::UNKNOWN.into(), |r| r.build)
                            ));
                        }
                    }
                }
                half.finish(&ours).await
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
    let mux = Arc::new(Mux::start(
        chan,
        role == Role::Initiator,
        mux_cfg,
        peer.mux_peer(),
    ));
    if role == Role::Initiator && peer.admission() {
        let verdict = tokio::time::timeout(limit, mux.admission()).await;
        let Ok(Some(admitted)) = verdict else {
            mux.close();
            return Err(match (mux.bye(), verdict) {
                (Some(bye), _) => bye.into(),
                (None, Err(_)) => {
                    anyhow!("the server gave no verdict on the session within {limit:?}")
                }
                (None, Ok(_)) => anyhow!("the server hung up before admitting the session"),
            });
        };
        match admitted.replaced {
            Some(bye) if bye.cause == Cause::TakenOver => {
                tracing::warn!(cause = %bye.cause, "this session took over the live one: {}", bye.reason)
            }
            Some(bye) => {
                tracing::info!(cause = %bye.cause, "this session replaced a lost one: {}", bye.reason)
            }
            None => {}
        }
    }
    Ok((mux, peer))
}

/// Forward in both directions until the mux goes down, a forwarder side
/// fails, or `stop` resolves. Only a main session binds `cfg.forwards`. On
/// return the local listeners are closed and the mux is down, so every relay
/// still using it fails. A session the peer ended with a reason returns that
/// [`crate::proto::Bye`] as its error.
pub async fn run(
    mux: Arc<Mux>,
    cfg: &SessionConfig,
    role: SessionRole,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    let res = forward(&mux, cfg, role, stop).await;
    end(&mux, res)
}

/// [`run`] without taking the mux down: on return the local listeners are
/// closed, but the mux may still be up for the caller to [`end`].
pub(crate) async fn forward(
    mux: &Arc<Mux>,
    cfg: &SessionConfig,
    role: SessionRole,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    let forwards = match role {
        SessionRole::Main => cfg.forwards.clone(),
        SessionRole::Side => Vec::new(),
    };
    tokio::select! {
        r = forward::run_listen_side(mux.clone(), forwards, &cfg.tuning, &cfg.metrics) => r.context("forward listen side"),
        r = forward::run_accept_side(mux.clone(), cfg.policy.clone(), cfg.metrics.clone(), &cfg.tuning.forward) => r.context("forward accept side"),
        () = stop => Ok(()),
    }
}

/// Take the mux down after [`forward`] returned `res`.
pub(crate) fn end(mux: &Mux, res: Result<()>) -> Result<()> {
    mux.close();
    match mux.bye() {
        Some(bye) => Err(bye.into()),
        None => res,
    }
}

/// Lets a repeating log line through once per interval and counts the rest.
#[derive(Debug)]
pub struct Throttle {
    every: Duration,
    last: Option<Instant>,
    held: u64,
}

impl Throttle {
    pub fn new(every: Duration) -> Throttle {
        Throttle {
            every,
            last: None,
            held: 0,
        }
    }

    /// `Some(n)` when a line is due, `n` lines having been held back since
    /// the last one.
    pub fn due(&mut self) -> Option<u64> {
        let now = Instant::now();
        if self.last.is_some_and(|last| now < last + self.every) {
            self.held += 1;
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.held))
    }

    /// The next line is due at once.
    pub fn reset(&mut self) {
        self.last = None;
        self.held = 0;
    }
}

/// `" (n more since the last report)"`, or nothing for none.
pub fn held_note(held: u64) -> String {
    if held == 0 {
        String::new()
    } else {
        format!(" ({held} more since the last report)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttle_lets_one_line_through_per_interval_and_counts_the_rest() {
        let mut t = Throttle::new(Duration::from_secs(3600));
        assert_eq!(t.due(), Some(0));
        assert_eq!(t.due(), None);
        assert_eq!(t.due(), None);
        t.last = Some(Instant::now() - Duration::from_secs(3601));
        assert_eq!(t.due(), Some(2));
        assert_eq!(t.due(), None);
        t.reset();
        assert_eq!(t.due(), Some(0));
    }
}
