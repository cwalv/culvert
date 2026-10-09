//! One authenticated tunnel session, the same on both ends: the Noise
//! handshake under a deadline, the mux, and both directions of the forwarder.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::sync::watch;

use crate::config::{ms, Config};
use crate::events::{Cause, Events, Lifecycle, Scope, Side};
use crate::forward::{self, DialPolicy, Forward, Listeners};
use crate::hello::{Ask, Hello, PeerLog, SessionRole};
use crate::metrics::Metrics;
use crate::mux::Mux;
use crate::proto::{Admitted, Bye, Cause as ProtoCause};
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
    pub events: Arc<Events>,
    /// The `forwards` listeners, shared by every clone of this config: one
    /// set per process, across its sessions.
    pub listeners: Arc<Listeners>,
    /// The process's graceful stop, shared by every clone of this config.
    pub shutdown: Shutdown,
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
            events: Arc::default(),
            listeners: Arc::default(),
            shutdown: Shutdown::default(),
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

/// A process's graceful stop: begun once, by SIGTERM or SIGINT. Every
/// session running then drains, says why to its peer and ends.
#[derive(Clone)]
pub struct Shutdown(Arc<Stopping>);

struct Stopping {
    begun: watch::Sender<bool>,
    /// Sessions that have not ended yet.
    running: watch::Sender<usize>,
}

impl Default for Shutdown {
    fn default() -> Shutdown {
        Shutdown(Arc::new(Stopping {
            begun: watch::Sender::new(false),
            running: watch::Sender::new(0),
        }))
    }
}

impl Shutdown {
    /// A shutdown begun by the first SIGTERM or SIGINT this process gets.
    pub fn on_signals() -> Result<Shutdown> {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).context("listen for SIGTERM")?;
        let mut int = signal(SignalKind::interrupt()).context("listen for SIGINT")?;
        let shutdown = Shutdown::default();
        let begin = shutdown.clone();
        tokio::spawn(async move {
            let name = tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = int.recv() => "SIGINT",
            };
            tracing::info!("culvert: {name}: shutting down");
            begin.begin();
        });
        Ok(shutdown)
    }

    pub fn begin(&self) {
        self.0.begun.send_replace(true);
    }

    pub fn is_begun(&self) -> bool {
        *self.0.begun.borrow()
    }

    /// Resolves once the shutdown has begun.
    pub async fn begun(&self) {
        let mut begun = self.0.begun.subscribe();
        let _ = begun.wait_for(|b| *b).await;
    }

    /// Counts a session as running until the guard drops.
    pub fn running(&self) -> Running {
        self.0.running.send_modify(|n| *n += 1);
        Running(self.clone())
    }

    /// Resolves once no session is running.
    pub async fn finished(&self) {
        let mut running = self.0.running.subscribe();
        let _ = running.wait_for(|n| *n == 0).await;
    }
}

/// See [`Shutdown::running`].
pub struct Running(Shutdown);

impl Drop for Running {
    fn drop(&mut self) {
        self.0 .0.running.send_modify(|n| *n -= 1);
    }
}

/// The peer did not finish the Noise handshake in time.
#[derive(Debug)]
pub struct HandshakeTimeout(pub Duration);

impl std::fmt::Display for HandshakeTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "noise handshake timed out after {:?}", self.0)
    }
}

impl std::error::Error for HandshakeTimeout {}

/// The server gave no verdict on the session in time.
#[derive(Debug)]
pub struct NoVerdict(pub Duration);

impl std::fmt::Display for NoVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the server gave no verdict on the session within {:?}",
            self.0
        )
    }
}

impl std::error::Error for NoVerdict {}

/// A side session's server predates side sessions and stdio streams; holds
/// its build.
#[derive(Debug)]
pub struct OldServer(pub String);

impl std::fmt::Display for OldServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the server (build {}) predates side sessions and stdio streams; upgrade it",
            self.0
        )
    }
}

impl std::error::Error for OldServer {}

/// An authenticated session: its mux, what the peer said about itself, and
/// its lifecycle events.
pub struct Session {
    pub mux: Arc<Mux>,
    pub peer: Hello,
    /// Initiator only: what the session this one displaced was told.
    pub replaced: Option<Bye>,
    life: Lifecycle,
}

impl Session {
    /// The fields this session's events share.
    pub fn scope(&self) -> &Scope {
        self.life.scope()
    }

    /// Since the session's transport was set up.
    pub fn elapsed(&self) -> Duration {
        self.life.elapsed()
    }

    /// The session is admitted and runs.
    pub fn up(&mut self) {
        self.life.up();
    }

    /// Ends a session that never ran, for `bye`.
    pub fn refuse(self, bye: &Bye) {
        self.mux.close();
        let (moved, rtt) = (self.mux.moved(), self.mux.rtt());
        self.life.down(
            Cause::of_bye(bye.cause),
            Some(bye.reason.clone()),
            Some(moved),
            rtt,
        );
    }
}

/// [`open`], the responder admitting the session at once: a session ready
/// to [`run`].
pub async fn establish(t: Box<dyn Transport>, cfg: &SessionConfig, role: Role) -> Result<Session> {
    let mut session = open(t, cfg, role).await?;
    if role == Role::Responder && session.peer.admission() {
        session.mux.admit(Admitted { replaced: None });
    }
    session.up();
    Ok(session)
}

/// Authenticate the peer over `t`, refuse it if it speaks another protocol,
/// and start the mux. A peer that does not finish the handshake within
/// `session.handshake_timeout_ms` is dropped. The initiator, against a server
/// that takes part in admission, returns only once admitted, waiting as long
/// again for the verdict; a refusal is an
/// error holding the server's [`crate::proto::Bye`]. The responder owes a
/// peer that takes part in admission its verdict. An attempt that fails
/// emits its `session_down`.
pub async fn open(t: Box<dyn Transport>, cfg: &SessionConfig, role: Role) -> Result<Session> {
    let side = match role {
        Role::Initiator => Side::Client,
        Role::Responder => Side::Server,
    };
    let mut life = Lifecycle::new(&cfg.events, side, Some(t.name()), t.remote());
    if role == Role::Initiator {
        life.set_instance(Some(cfg.instance.clone()));
        life.set_role(cfg.role);
    }
    match handshake(t, cfg, role, &mut life).await {
        Ok((mux, peer, replaced)) => Ok(Session {
            mux,
            peer,
            replaced,
            life,
        }),
        Err(e) => {
            let cause = Cause::of_error(&e, Cause::HandshakeFailed);
            life.down(cause, Some(format!("{e:#}")), None, None);
            Err(e)
        }
    }
}

async fn handshake(
    t: Box<dyn Transport>,
    cfg: &SessionConfig,
    role: Role,
    life: &mut Lifecycle,
) -> Result<(Arc<Mux>, Hello, Option<Bye>)> {
    let mux_cfg = cfg.tuning.mux_for(t.name());
    let ask = (role == Role::Initiator).then(|| cfg.ask());
    let ours = Hello::ours(t.name(), mux_cfg.receive_window_bytes, ask.as_ref()).encode();
    let answered = AtomicBool::new(false);
    let handshake = async {
        match role {
            Role::Initiator => {
                let half = SecureChannel::initiate(t, &cfg.our_key, &cfg.peer_pub).await?;
                answered.store(true, Ordering::Relaxed);
                // A server without admission would make a side session its
                // main one, ending the live main session, and one without
                // refusals may dial what its policy does not list: stop
                // before message 3, which is what would establish it.
                if cfg.role == SessionRole::Side {
                    if let Ok(server) = Hello::decode(half.peer_hello()) {
                        if !server.admission() || !server.refusals() {
                            return Err(OldServer(
                                server
                                    .record
                                    .map_or(crate::hello::UNKNOWN.into(), |r| r.build),
                            )
                            .into());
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
    let mut chan = match tokio::time::timeout(limit, handshake).await {
        Ok(chan) => chan.context("noise handshake")?,
        Err(_) if role == Role::Initiator && !answered.load(Ordering::Relaxed) => {
            return Err(anyhow::Error::new(HandshakeTimeout(limit)).context(format!(
                "the server never answered handshake message 1: {}",
                crate::secure::wrong_key_hint(&cfg.our_key, &cfg.peer_pub)
            )));
        }
        Err(_) => return Err(HandshakeTimeout(limit).into()),
    };
    life.authenticated(chan.session_id(), &cfg.peer_pub);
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
    life.peer(&peer);
    cfg.peer_log.note(&peer);
    let mux = Arc::new(Mux::start(
        chan,
        role == Role::Initiator,
        mux_cfg,
        peer.mux_peer(),
    ));
    let mut replaced = None;
    if role == Role::Initiator && peer.admission() {
        let verdict = tokio::time::timeout(limit, mux.admission()).await;
        let Ok(Some(admitted)) = verdict else {
            let down = mux.down();
            mux.close();
            return Err(match (mux.bye(), verdict, down) {
                (Some(bye), _, _) => bye.into(),
                (None, Err(_), _) => NoVerdict(limit).into(),
                (None, Ok(_), down) => {
                    use crate::mux::Down;
                    use crate::transport::LinkEnd;
                    match down {
                        // How a server ends a client whose key it does not
                        // pin; over sse the session is then gone.
                        Some(Down::PeerClosed | Down::Link(LinkEnd::SessionGone)) => {
                            anyhow::Error::new(Down::PeerClosed).context(format!(
                                "the server closed the session during the handshake: {}",
                                crate::secure::unpinned_client_hint(&cfg.our_key)
                            ))
                        }
                        down => anyhow::Error::new(down.unwrap_or(Down::Closed))
                            .context("the session ended before the server admitted it"),
                    }
                }
            });
        };
        match &admitted.replaced {
            Some(bye) if bye.cause == crate::proto::Cause::TakenOver => {
                tracing::warn!(cause = %bye.cause, "this session took over the live one: {}", bye.reason)
            }
            Some(bye) => {
                tracing::info!(cause = %bye.cause, "this session replaced a lost one: {}", bye.reason)
            }
            None => {}
        }
        replaced = admitted.replaced;
    }
    Ok((mux, peer, replaced))
}

/// Forward in both directions until the mux goes down, a forwarder side
/// fails, or `stop` resolves. A main session binds `cfg.forwards` if they
/// are not bound yet ([`Listeners::bind`]) and takes their connections while
/// it runs. On return the mux is down, so every relay still using it fails,
/// and the session's `session_down` is emitted. Every end but `stop` is an
/// error: the peer's [`crate::proto::Bye`] if it gave a reason, else why the
/// mux went down ([`crate::mux::Down`]) or the forwarder failed.
pub async fn run(
    session: Session,
    cfg: &SessionConfig,
    role: SessionRole,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    let _running = cfg.shutdown.running();
    let mut shutting_down = false;
    let stop = async {
        tokio::select! {
            () = stop => {}
            () = cfg.shutdown.begun() => shutting_down = true,
        }
    };
    let res = forward(&session, cfg, role, stop).await;
    if shutting_down {
        shut_down(session, cfg).await;
        return Ok(());
    }
    end(session, res, None)
}

/// End `session` as this process stops: the listeners close (unlinking
/// their unix paths), streams still open get `session.shutdown_drain_ms` to
/// finish while new ones from the peer are refused, then a `Bye` with cause
/// [`ProtoCause::Shutdown`] goes out behind everything queued, within
/// `session.shutdown_flush_ms`, and `session_down` says `shutdown`. Returns
/// what the peer was told.
pub async fn shut_down(session: Session, cfg: &SessionConfig) -> Bye {
    cfg.listeners.release().await;
    let bye = Bye {
        cause: ProtoCause::Shutdown,
        reason: format!(
            "the {} is shutting down",
            match session.scope().side() {
                Side::Server => "server",
                Side::Client => "client",
            }
        ),
    };
    let mux = &session.mux;
    let refuse_new = async {
        while let Some((_, stream)) = mux.accept().await {
            stream.refuse(format!("{}: {}", Cause::Shutdown, bye.reason));
        }
    };
    tokio::select! {
        _ = tokio::time::timeout(ms(cfg.tuning.session.shutdown_drain_ms), mux.idle()) => {}
        () = refuse_new => {}
    }
    mux.finish(session.peer.admission().then(|| bye.clone()));
    let _ = tokio::time::timeout(ms(cfg.tuning.session.shutdown_flush_ms), mux.flushed()).await;
    let _ = end(session, Ok(()), Some(bye.clone()));
    bye
}

/// [`run`] without taking the mux down: on return the session no longer
/// takes new connections, but the mux may still be up for the caller to
/// [`end`]. `Ok` only when `stop` resolved.
pub async fn forward(
    session: &Session,
    cfg: &SessionConfig,
    role: SessionRole,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    let mux = &session.mux;
    let scope = session.scope();
    let _published = match role {
        SessionRole::Main => {
            let process = Scope::new(&cfg.events, scope.side());
            // The client this session replaced may be on this host, still
            // letting go of the same addresses.
            let patience = match session.replaced {
                Some(_) => ms(cfg.tuning.session.takeover_timeout_ms),
                None => Duration::ZERO,
            };
            cfg.listeners
                .bind(&cfg.forwards, &cfg.tuning, &cfg.metrics, &process, patience)
                .await?;
            cfg.metrics.track(mux);
            Some(
                cfg.listeners
                    .publish(mux, scope, forward::Refusals(session.peer.refusals())),
            )
        }
        SessionRole::Side => None,
    };
    let res = tokio::select! {
        r = forward::run_accept_side(mux.clone(), cfg.policy.clone(), cfg.metrics.clone(), &cfg.tuning.forward, scope) => r.context("forward accept side"),
        () = stop => return Ok(()),
    };
    // The accept side returns `Ok` only once the mux is down.
    match (res, mux.down()) {
        (Ok(()), Some(down)) => Err(down.into()),
        (res, _) => res,
    }
}

/// Take the session down after [`forward`] returned `res`, having told the
/// peer `said` if anything, and emit its `session_down`.
pub fn end(session: Session, res: Result<()>, said: Option<Bye>) -> Result<()> {
    let Session { mux, life, .. } = session;
    mux.close();
    let theirs = mux.bye();
    let (cause, reason) = match (&said, &theirs, &res) {
        (Some(bye), _, _) | (None, Some(bye), _) => {
            (Cause::of_bye(bye.cause), Some(bye.reason.clone()))
        }
        (None, None, Err(e)) => (
            Cause::of_error(e, Cause::ForwardFailed),
            Some(format!("{e:#}")),
        ),
        (None, None, Ok(())) => (Cause::Closed, None),
    };
    life.down(cause, reason, Some(mux.moved()), mux.rtt());
    match theirs {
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
