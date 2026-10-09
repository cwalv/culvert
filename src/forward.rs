use std::future::Future;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::task::{ready, Context as TaskContext, Poll};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{watch, Mutex as AsyncMutex};

use crate::config::{ms, Config, ForwardConfig, ProbeConfig};
use crate::events::{Cause, Kind, Scope, Side};
use crate::metrics::{ForwardStat, Metrics};
use crate::mux::{DownWatch, Mux, Refused, Stream};
use crate::transport::AbortOnDrop;

/// A forwardable endpoint: a Unix-domain socket path or a TCP host:port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Unix(String),
    Tcp(String),
}

impl Endpoint {
    pub fn parse(s: &str) -> Result<Self> {
        if let Some(path) = s.strip_prefix("unix:") {
            if path.is_empty() {
                bail!("empty unix path in endpoint '{s}'");
            }
            Ok(Endpoint::Unix(path.to_string()))
        } else if let Some(hostport) = s.strip_prefix("tcp:") {
            if !hostport.contains(':') {
                bail!("tcp endpoint needs host:port in '{s}'");
            }
            Ok(Endpoint::Tcp(hostport.to_string()))
        } else {
            bail!("endpoint must start with 'unix:' or 'tcp:': '{s}'");
        }
    }

    /// The wire spec this endpoint parses back out of, e.g. `unix:/tmp/x.sock`.
    /// This is exactly what goes in a mux `Open { dial }` frame.
    pub fn to_spec(&self) -> String {
        match self {
            Endpoint::Unix(path) => format!("unix:{path}"),
            Endpoint::Tcp(hostport) => format!("tcp:{hostport}"),
        }
    }
}

/// The endpoints this side's accept path may dial on the peer's behalf.
///
/// Deny by default. The peer is authenticated (Noise), not trusted: an agent
/// on the far end processes adversarial data and can be steered, and it holds
/// its key legitimately. So a tunnel grants exactly the listed endpoints —
/// never "anything this host can reach" (a Docker socket, the LAN, ...).
/// Matching is exact on the parsed endpoint: `tcp:localhost:3000` does not
/// match an allowed `tcp:127.0.0.1:3000`, and no unix path is normalized.
#[derive(Debug, Clone, Default)]
pub struct DialPolicy {
    allowed: Vec<Endpoint>,
}

impl DialPolicy {
    /// Parse `--allow-dial` specs (`unix:/path` or `tcp:host:port`).
    pub fn parse(specs: &[String]) -> Result<Self> {
        let allowed = specs
            .iter()
            .map(|s| Endpoint::parse(s.trim()).with_context(|| format!("--allow-dial '{s}'")))
            .collect::<Result<_>>()?;
        Ok(DialPolicy { allowed })
    }

    pub fn allows(&self, ep: &Endpoint) -> bool {
        self.allowed.contains(ep)
    }

    pub fn allowed(&self) -> &[Endpoint] {
        &self.allowed
    }
}

/// A single forward: this side binds a listener at `listen`, and for each
/// accepted connection the peer dials `dial_on_peer` on its side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    pub listen: Endpoint,
    pub dial_on_peer: Endpoint,
}

impl Forward {
    /// Parse `LISTEN => peer:TARGET`, e.g.
    /// `unix:/tmp/x.sock => peer:unix:/run/hatch/y.sock`.
    pub fn parse(spec: &str) -> Result<Self> {
        let (left, right) = spec
            .split_once("=>")
            .with_context(|| format!("forward spec needs '=>': '{spec}'"))?;
        let listen = Endpoint::parse(left.trim())?;
        let right = right.trim();
        let target = right
            .strip_prefix("peer:")
            .with_context(|| format!("forward target must start with 'peer:': '{right}'"))?;
        let dial_on_peer = Endpoint::parse(target.trim())?;
        Ok(Forward {
            listen,
            dial_on_peer,
        })
    }
}

/// A connected local socket, erased to one dynamic type so `Unix`/`Tcp` share
/// the same relay code path.
pub trait Socket: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Socket for T {}

/// A bound local listener, either flavor of [`Endpoint`].
pub enum Listener {
    Unix(UnixListener),
    Tcp(TcpListener),
}

/// A forward listener that could not be bound; for a unix path, says who
/// owns what is in the way.
#[derive(Debug)]
pub struct BindFailed {
    pub why: String,
    /// Another socket holds the address.
    pub in_use: bool,
}

impl std::fmt::Display for BindFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for BindFailed {}

/// Bind a listener for `ep`. For a Unix socket, unlinks a stale path first
/// (a prior unclean shutdown otherwise leaves `AddrInUse`).
pub async fn bind_listener(ep: &Endpoint) -> Result<Listener, BindFailed> {
    match ep {
        Endpoint::Unix(path) => {
            let unlinked = match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
            match UnixListener::bind(path) {
                Ok(listener) => Ok(Listener::Unix(listener)),
                Err(e) => {
                    let mut why = format!("bind unix {path}: {e}");
                    if let Err(e) = unlinked {
                        why.push_str(&format!("; removing what is there failed: {e}"));
                    }
                    why.push_str(&owner_note(Path::new(path)));
                    Err(BindFailed {
                        why,
                        in_use: e.kind() == std::io::ErrorKind::AddrInUse,
                    })
                }
            }
        }
        Endpoint::Tcp(hostport) => TcpListener::bind(hostport)
            .await
            .map(Listener::Tcp)
            .map_err(|e| BindFailed {
                why: format!("bind tcp {hostport}: {e}"),
                in_use: e.kind() == std::io::ErrorKind::AddrInUse,
            }),
    }
}

/// Who owns `path`, if it exists, against who this process runs as.
fn owner_note(path: &Path) -> String {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return String::new();
    };
    let me = std::fs::metadata("/proc/self").map(|m| m.uid()).ok();
    let us = me.map_or("this process".into(), |uid| {
        format!("this process runs as {}", user_name(uid))
    });
    format!(
        " ({} exists, owned by {}; {us})",
        path.display(),
        user_name(meta.uid())
    )
}

/// `uid` with its name from `/etc/passwd`, when it has one.
fn user_name(uid: u32) -> String {
    let name = std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let mut fields = line.split(':');
                let name = fields.next()?;
                (fields.nth(1)?.parse::<u32>().ok()? == uid).then(|| name.to_string())
            })
        });
    match name {
        Some(name) => format!("uid {uid} ({name})"),
        None => format!("uid {uid}"),
    }
}

impl Listener {
    pub async fn accept(&self, cfg: &ForwardConfig) -> Result<Box<dyn Socket>> {
        match self {
            Listener::Unix(l) => {
                let (sock, _) = l.accept().await.context("accept unix connection")?;
                Ok(Box::new(sock))
            }
            Listener::Tcp(l) => {
                let (sock, _) = l.accept().await.context("accept tcp connection")?;
                sock.set_nodelay(cfg.tcp_nodelay)
                    .context("set TCP_NODELAY")?;
                Ok(Box::new(sock))
            }
        }
    }
}

/// A dial that missed `forward.dial_timeout_ms`.
#[derive(Debug)]
pub struct DialTimeout(pub std::time::Duration);

impl std::fmt::Display for DialTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "timed out after {:?}", self.0)
    }
}

impl std::error::Error for DialTimeout {}

/// Connect to `ep` within `forward.dial_timeout_ms`.
pub async fn dial(ep: &Endpoint, cfg: &ForwardConfig) -> Result<Box<dyn Socket>> {
    let limit = ms(cfg.dial_timeout_ms);
    match tokio::time::timeout(limit, dial_now(ep, cfg)).await {
        Ok(dialed) => dialed,
        Err(_) => {
            Err(anyhow::Error::new(DialTimeout(limit)).context(format!("dial {}", ep.to_spec())))
        }
    }
}

async fn dial_now(ep: &Endpoint, cfg: &ForwardConfig) -> Result<Box<dyn Socket>> {
    match ep {
        Endpoint::Unix(path) => {
            let sock = UnixStream::connect(path)
                .await
                .with_context(|| format!("dial unix {path}"))?;
            Ok(Box::new(sock))
        }
        Endpoint::Tcp(hostport) => {
            let sock = TcpStream::connect(hostport)
                .await
                .with_context(|| format!("dial tcp {hostport}"))?;
            sock.set_nodelay(cfg.tcp_nodelay)
                .context("set TCP_NODELAY")?;
            Ok(Box::new(sock))
        }
    }
}

/// The forward listeners of one process: bound by the first main session
/// admitted, kept across the sessions after it, each accepted connection
/// relayed over whichever session is live. A connection accepted while
/// none is waits up to `forward.session_wait_ms` for one.
pub struct Listeners {
    live: watch::Sender<Live>,
    bound: AsyncMutex<Vec<BoundForward>>,
}

impl Default for Listeners {
    fn default() -> Listeners {
        Listeners {
            live: watch::Sender::new(Live::Gap),
            bound: AsyncMutex::default(),
        }
    }
}

/// The session new connections go to.
#[derive(Clone)]
enum Live {
    Gap,
    /// Held weakly: the listeners never keep a session's tunnel up.
    Up(Weak<Mux>, Box<Scope>, Draining, Refusals),
    /// Released: connections still waiting are closed.
    Released,
}

/// Set once the peer refused a stream because it is shutting down: new
/// connections then wait for the next session.
#[derive(Clone, Default)]
struct Draining(Arc<AtomicBool>);

/// Whether the session's peer polices its dials and says why a stream ended
/// badly ([`crate::hello::Hello::refusals`]).
#[derive(Clone, Copy)]
pub struct Refusals(pub bool);

/// A live session, as a connection uses it.
struct Route {
    mux: Arc<Mux>,
    scope: Scope,
    draining: Draining,
}

impl Live {
    fn session(&self) -> Option<Route> {
        match self {
            Live::Up(_, _, draining, _) if draining.0.load(Ordering::Relaxed) => None,
            Live::Up(mux, scope, draining, _) => {
                mux.upgrade().filter(|mux| !mux.is_down()).map(|mux| Route {
                    mux,
                    scope: Scope::clone(scope),
                    draining: draining.clone(),
                })
            }
            _ => None,
        }
    }

    fn refusals(&self) -> Refusals {
        match self {
            Live::Up(_, _, _, refusals) => *refusals,
            _ => Refusals(false),
        }
    }
}

impl Listeners {
    /// Bind every forward of `forwards` not bound yet, emitting
    /// `forward_bound` on `scope`. An address in use is tried again every
    /// `forward.bind_retry_ms` until `patience` has passed. A client stops
    /// at the first that fails ([`BindFailed`]); a server emits
    /// `forward_bind_failed` for it and binds the rest, trying it again on
    /// the next call.
    pub async fn bind(
        &self,
        forwards: &[Forward],
        cfg: &Config,
        metrics: &Metrics,
        scope: &Scope,
        patience: std::time::Duration,
    ) -> Result<()> {
        let mut bound = self.bound.lock().await;
        let deadline = tokio::time::Instant::now() + patience;
        for fwd in forwards {
            if bound.iter().any(|b| b.listen == fwd.listen) {
                continue;
            }
            let dial = fwd.dial_on_peer.to_spec();
            let listen = fwd.listen.to_spec();
            let bound_now = loop {
                match bind_listener(&fwd.listen).await {
                    Err(failed) if failed.in_use && tokio::time::Instant::now() < deadline => {
                        tokio::time::sleep(ms(cfg.forward.bind_retry_ms)).await;
                    }
                    other => break other,
                }
            };
            let listener = match bound_now {
                Ok(listener) => listener,
                Err(failed) if scope.side() == Side::Server => {
                    tracing::warn!("forward {listen} => peer {dial} not bound: {failed}");
                    scope.emit(Kind::ForwardBindFailed, |e| {
                        e.listen = Some(listen.clone());
                        e.forward = Some(dial.clone());
                        e.cause = Some(Cause::ForwardFailed);
                        e.reason = Some(failed.why.clone());
                    });
                    continue;
                }
                Err(failed) => return Err(failed.into()),
            };
            let identity = match &fwd.listen {
                Endpoint::Unix(path) => std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino())),
                Endpoint::Tcp(_) => None,
            };
            let stat = metrics.forward(&dial);
            let mut tasks = vec![AbortOnDrop(tokio::spawn(accept_loop(
                listener,
                self.live.subscribe(),
                Endpoints {
                    listen: Some(listen.clone()),
                    dial: dial.clone(),
                },
                stat.clone(),
                cfg.forward.clone(),
            )))];
            // Idle-gated active dial-check: real traffic (on_open/on_close)
            // suppresses it, so it adds traffic only in quiet times.
            if cfg.forward.probe.enabled {
                tasks.push(AbortOnDrop(tokio::spawn(idle_probe(
                    self.live.subscribe(),
                    dial.clone(),
                    stat,
                    cfg.forward.probe.clone(),
                ))));
            }
            scope.emit(Kind::ForwardBound, |e| {
                e.listen = Some(listen.clone());
                e.forward = Some(dial.clone());
            });
            bound.push(BoundForward {
                listen: fwd.listen.clone(),
                identity,
                _tasks: tasks,
                scope: scope.clone(),
                dial,
            });
        }
        self.live.send_if_modified(|live| match live {
            Live::Released => {
                *live = Live::Gap;
                true
            }
            _ => false,
        });
        Ok(())
    }

    /// New connections go to `mux`, whose peer `refusals` describes, until
    /// the returned guard drops.
    pub fn publish(&self, mux: &Arc<Mux>, scope: &Scope, refusals: Refusals) -> Published<'_> {
        self.live.send_replace(Live::Up(
            Arc::downgrade(mux),
            Box::new(scope.clone()),
            Draining::default(),
            refusals,
        ));
        Published {
            listeners: self,
            mux: Arc::downgrade(mux),
        }
    }

    /// [`carry`] `sock` over the session these listeners publish: a stream
    /// to an endpoint the caller chose, carried as forwarded connections
    /// are, but only over a session whose peer polices its dials and says
    /// why a stream ended badly.
    pub async fn carry(
        &self,
        sock: &mut dyn Socket,
        at: &Endpoints,
        stat: &ForwardStat,
        cfg: &ForwardConfig,
    ) -> Result<Relayed, NotCarried> {
        carry(sock, self.live.subscribe(), at, stat, cfg, Refusals(true)).await
    }

    /// Close every listener, unlinking each unix path still ours, and every
    /// connection waiting for a session; relays already running go on.
    pub async fn release(&self) {
        let released = std::mem::take(&mut *self.bound.lock().await);
        self.live.send_replace(Live::Released);
        drop(released);
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        self.live.send_replace(Live::Released);
        self.bound.get_mut().clear();
    }
}

/// See [`Listeners::publish`].
pub struct Published<'a> {
    listeners: &'a Listeners,
    mux: Weak<Mux>,
}

impl Drop for Published<'_> {
    fn drop(&mut self) {
        self.listeners.live.send_if_modified(|live| match live {
            Live::Up(mux, _, _, _) if mux.ptr_eq(&self.mux) => {
                *live = Live::Gap;
                true
            }
            _ => false,
        });
    }
}

/// A bound forward listener: its tasks, and the path to unlink.
struct BoundForward {
    listen: Endpoint,
    /// The unix socket file this side bound, to unlink only while it is
    /// still that file.
    identity: Option<(u64, u64)>,
    _tasks: Vec<AbortOnDrop>,
    scope: Scope,
    dial: String,
}

impl Drop for BoundForward {
    fn drop(&mut self) {
        if let (Endpoint::Unix(path), Some(ours)) = (&self.listen, self.identity) {
            let now = std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()));
            if now == Some(ours) {
                let _ = std::fs::remove_file(path);
            }
        }
        self.scope.emit(Kind::ForwardUnbound, |e| {
            e.listen = Some(self.listen.to_spec());
            e.forward = Some(self.dial.clone());
        });
    }
}

/// The live session and what its peer reports, waiting until `deadline`
/// for one; `None` if none comes or the listeners are released.
async fn live_session(
    mut live: watch::Receiver<Live>,
    deadline: tokio::time::Instant,
) -> Option<(Route, Refusals)> {
    let waiting = async {
        loop {
            let now = live.borrow_and_update().clone();
            if let Some(up) = now.session() {
                return Some((up, now.refusals()));
            }
            if matches!(now, Live::Released) || live.changed().await.is_err() {
                return None;
            }
        }
    };
    tokio::time::timeout_at(deadline, waiting)
        .await
        .ok()
        .flatten()
}

/// What a forwarded stream's events name: the local listener, if this side
/// accepted it, and the endpoint dialed.
#[derive(Clone)]
pub struct Endpoints {
    pub listen: Option<String>,
    pub dial: String,
}

/// One forwarded stream, from `stream_open` to its `stream_closed`.
struct StreamEvents {
    scope: Scope,
    at: Endpoints,
    id: u32,
    started: Instant,
}

impl StreamEvents {
    fn open(scope: &Scope, at: &Endpoints, id: u32) -> StreamEvents {
        let ev = StreamEvents {
            scope: scope.clone(),
            at: at.clone(),
            id,
            started: Instant::now(),
        };
        ev.emit(Kind::StreamOpen, |_| {});
        ev
    }

    fn emit(&self, kind: Kind, fill: impl FnOnce(&mut crate::events::Event)) {
        self.scope.emit(kind, |e| {
            e.listen = self.at.listen.clone();
            e.forward = Some(self.at.dial.clone());
            e.stream = Some(self.id);
            fill(e);
        });
    }

    fn closed(self, relayed: &Relayed) {
        let duration = self.started.elapsed();
        self.emit(Kind::StreamClosed, |e| {
            e.bytes_out = Some(relayed.to_peer);
            e.bytes_in = Some(relayed.from_peer);
            e.duration_ms = Some(duration.as_millis() as u64);
            if let Some((cause, reason)) = &relayed.failed {
                e.cause = Some(*cause);
                e.reason = Some(reason.clone());
            }
        });
    }

    /// The stream was not taken on: the peer is told why, as `<cause>:
    /// <reason>` in its `Close`.
    fn refused(self, stream: Stream, cause: Cause, reason: String) {
        stream.refuse(format!("{cause}: {reason}"));
        self.closed(&Relayed {
            to_peer: 0,
            from_peer: 0,
            failed: Some((cause, reason)),
        });
    }
}

/// What a peer's refusal of a stream says: its cause, if it names one this
/// build knows, and its reason.
fn peer_refusal(refused: &Refused) -> (Cause, String) {
    match refused.0.split_once(": ") {
        Some((name, reason)) => match Cause::named(name) {
            Some(cause) => (cause, reason.to_string()),
            None => (Cause::DialFailed, refused.0.clone()),
        },
        None => (Cause::DialFailed, refused.0.clone()),
    }
}

async fn accept_loop(
    listener: Listener,
    live: watch::Receiver<Live>,
    at: Endpoints,
    stat: Arc<ForwardStat>,
    cfg: ForwardConfig,
) {
    loop {
        let mut sock = match listener.accept(&cfg).await {
            Ok(sock) => sock,
            Err(e) => {
                tracing::warn!("forward listener accept failed: {e:#}");
                continue;
            }
        };
        let live = live.clone();
        let at = at.clone();
        let stat = stat.clone();
        let cfg = cfg.clone();
        tokio::spawn(
            async move { carry(&mut *sock, live, &at, &stat, &cfg, Refusals(false)).await },
        );
    }
}

/// Why [`Listeners::carry`] relayed nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotCarried {
    /// No session came up within `forward.session_wait_ms`, or the
    /// listeners were released.
    NoSession,
    /// The live session's peer predates [`Refusals`].
    OldPeer,
}

/// Relays `sock` to `at.dial` on the peer over the live session, waiting up
/// to `forward.session_wait_ms` for one, and only over one whose peer
/// `needs` [`Refusals`]. A connection the peer refuses because it is
/// shutting down starts over on the next session, what it had sent replayed
/// first, unless the peer had answered it or it sent more than
/// `forward.replay_bytes`. An error if nothing was relayed.
async fn carry(
    sock: &mut dyn Socket,
    live: watch::Receiver<Live>,
    at: &Endpoints,
    stat: &ForwardStat,
    cfg: &ForwardConfig,
    needs: Refusals,
) -> Result<Relayed, NotCarried> {
    let wait = ms(cfg.session_wait_ms);
    let deadline = tokio::time::Instant::now() + wait;
    let mut replay = Replay::up_to(cfg.replay_bytes as usize);
    let mut refused = None;
    let relayed = loop {
        let Some((route, refusals)) = live_session(live.clone(), deadline).await else {
            tracing::debug!(
                "forward {}: no session within {wait:?}; closing a connection",
                at.dial
            );
            match refused {
                Some(relayed) => break relayed,
                None => return Err(NotCarried::NoSession),
            }
        };
        if needs.0 && !refusals.0 {
            match refused {
                Some(relayed) => break relayed,
                None => return Err(NotCarried::OldPeer),
            }
        }
        if refused.is_none() {
            stat.on_open();
        }
        let draining = route.draining.clone();
        let relayed = attempt(route, at, sock, &mut replay, cfg).await;
        if !matches!(relayed.failed, Some((Cause::Shutdown, _))) {
            break relayed;
        }
        draining.0.store(true, Ordering::Relaxed);
        if !replay.restart() {
            break relayed;
        }
        refused = Some(relayed);
    };
    stat.on_close(relayed.to_peer, relayed.from_peer);
    if let Some((cause, _)) = &relayed.failed {
        if cause.is_dial() {
            stat.on_dial_failure(cause.as_str());
        }
    }
    Ok(relayed)
}

/// One stream to `at.dial` over `route`, from `stream_open` to
/// `stream_closed`.
async fn attempt(
    route: Route,
    at: &Endpoints,
    sock: &mut dyn Socket,
    replay: &mut Replay,
    cfg: &ForwardConfig,
) -> Relayed {
    let stream = route.mux.open(at.dial.clone()).await;
    let down = route.mux.watch();
    drop(route.mux);
    let events = StreamEvents::open(&route.scope, at, stream.id());
    let relayed = relay(sock, replay, stream, down, cfg).await;
    events.closed(&relayed);
    relayed
}

/// Relays `sock` to `at.dial` on the peer over `mux`, the session `scope`
/// names, without waiting for another session or starting over.
pub async fn carry_on(
    mux: Arc<Mux>,
    scope: &Scope,
    at: &Endpoints,
    sock: &mut dyn Socket,
    cfg: &ForwardConfig,
) -> Relayed {
    let route = Route {
        mux,
        scope: scope.clone(),
        draining: Draining::default(),
    };
    attempt(route, at, sock, &mut Replay::up_to(0), cfg).await
}

/// Run the accepting side: for every peer-initiated `Open`, dial the
/// requested endpoint locally and relay bytes until either side closes.
/// Returns once the mux is down.
///
/// Only endpoints `policy` allows are dialed; any other request is refused
/// (the stream is dropped, closing it) before anything local is touched.
///
/// A dial spec prefixed `probe:` is an idle dial-check: dial the target, report
/// reachability as a short status payload (`ok` / `err:<class>`), and do NOT
/// relay. Probes obey the same policy (`err:notallowed`), so they can't be used
/// to map what this host can reach. `err:notallowed` is deliberately distinct
/// from `err:denied`, which is the OS refusing the dial (EACCES) on an allowed
/// endpoint — the two mean opposite fixes. Probes emit no events.
pub async fn run_accept_side(
    mux: Arc<Mux>,
    policy: Arc<DialPolicy>,
    metrics: Arc<Metrics>,
    cfg: &ForwardConfig,
    scope: &Scope,
) -> Result<()> {
    while let Some((dial_spec, mut stream)) = mux.accept().await {
        let policy = policy.clone();
        let metrics = metrics.clone();
        let cfg = cfg.clone();
        let down = mux.watch();
        let scope = scope.clone();
        tokio::spawn(async move {
            if let Some(real) = dial_spec.strip_prefix("probe:") {
                let status = match Endpoint::parse(real) {
                    Ok(ep) if !policy.allows(&ep) => {
                        tracing::warn!("refused probe of non-allowed endpoint '{real}'");
                        "err:notallowed".to_string()
                    }
                    Ok(ep) => match dial(&ep, &cfg).await {
                        Ok(_sock) => "ok".to_string(), // reachable; drop sock -> close
                        Err(e) => format!("err:{}", classify_dial_error(&e)),
                    },
                    Err(_) => "err:parse".to_string(),
                };
                let _ = stream.write_all(status.as_bytes()).await;
                let _ = stream.shutdown().await;
                return;
            }
            let at = Endpoints {
                listen: None,
                dial: dial_spec.clone(),
            };
            let events = StreamEvents::open(&scope, &at, stream.id());
            let ep = match Endpoint::parse(&dial_spec) {
                Ok(ep) => ep,
                Err(e) => {
                    tracing::warn!("peer requested an unparseable dial spec '{dial_spec}': {e:#}");
                    events.refused(stream, Cause::BadSpec, format!("{e:#}"));
                    return;
                }
            };
            if !policy.allows(&ep) {
                // One shared stat, not one per requested spec: a peer choosing
                // arbitrary specs must not grow the registry.
                tracing::warn!("refused dial of non-allowed endpoint '{dial_spec}'");
                metrics.forward("notallowed").on_dial_failure("notallowed");
                events.refused(stream, Cause::NotAllowed, "not in --allow-dial".into());
                return;
            }
            let stat = metrics.forward(&dial_spec);
            let sock = match dial(&ep, &cfg).await {
                Ok(sock) => sock,
                Err(e) => {
                    let class = classify_dial_error(&e);
                    tracing::warn!("dial {dial_spec} failed: {e:#}");
                    stat.on_dial_failure(&class);
                    let cause = match class.as_str() {
                        "timeout" => Cause::DialTimeout,
                        _ => Cause::DialFailed,
                    };
                    events.refused(stream, cause, format!("{e:#}"));
                    return;
                }
            };
            let mut sock = sock;
            let relayed = relay(&mut *sock, &mut Replay::up_to(0), stream, down, &cfg).await;
            events.closed(&relayed);
        });
    }
    Ok(())
}

/// What a relay moved, and why it ended if not cleanly.
#[derive(Debug)]
pub struct Relayed {
    pub to_peer: u64,
    pub from_peer: u64,
    pub failed: Option<(Cause, String)>,
}

/// What a local connection sent before the peer's first byte, kept so the
/// connection can start over on another session; given up once the peer
/// answers or more than its bound arrives.
struct Replay {
    kept: Option<Vec<u8>>,
    limit: usize,
    /// How much of `kept` this attempt has sent.
    sent: usize,
}

impl Replay {
    fn up_to(limit: usize) -> Replay {
        Replay {
            kept: (limit > 0).then(Vec::new),
            limit,
            sent: 0,
        }
    }

    /// Start over: what was kept is sent again first. `false` if nothing was
    /// kept to send.
    fn restart(&mut self) -> bool {
        self.sent = 0;
        self.kept.is_some()
    }
}

/// Copies both ways until both directions finish or the mux goes down,
/// starting with what `replay` holds. Once the mux is down, what the peer
/// sent before is still handed to the local socket, for up to
/// `forward.down_drain_ms`, before the relay ends. A relay its local socket
/// fails closes the stream with that cause, so the peer's relay ends too.
/// Holds no [`Mux`], so dropping the session takes its relays down.
async fn relay(
    sock: &mut dyn Socket,
    replay: &mut Replay,
    stream: Stream,
    down: DownWatch,
    cfg: &ForwardConfig,
) -> Relayed {
    let buffer = cfg.copy_buffer_bytes as usize;
    let delivered = AtomicBool::new(false);
    let mut local = Counted {
        inner: sock,
        replay,
        read: 0,
        written: 0,
        delivered: &delivered,
    };
    let cut = AtomicBool::new(false);
    let mut peer = ToPeer {
        stream,
        cut: &cut,
        broken: false,
    };
    let tunnel_down = || Some((Cause::TunnelDown, "tunnel down".to_string()));
    let copied = {
        let copy = tokio::io::copy_bidirectional_with_sizes(&mut local, &mut peer, buffer, buffer);
        tokio::pin!(copy);
        tokio::select! {
        copied = &mut copy => Some(copied),
        () = down.clone().closed() => {
            // The peer's last bytes, and its EOF, may be queued behind the
            // frame that took the mux down: deliver them, while the local
            // side's bytes, which can no longer go anywhere, wait.
            cut.store(true, Ordering::Relaxed);
            let drained = std::future::poll_fn(|cx| match copy.as_mut().poll(cx) {
                Poll::Ready(copied) => Poll::Ready(Some(copied)),
                Poll::Pending if delivered.load(Ordering::Relaxed) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            });
            tokio::time::timeout(ms(cfg.down_drain_ms), drained).await.ok().flatten()
        }
        }
    };
    let failed = match copied {
        Some(Err(e)) => match Refused::of(&e) {
            Some(refused) => Some(peer_refusal(refused)),
            None if down.is_down() => tunnel_down(),
            None => {
                tracing::debug!("forward relay ended: {e}");
                let reason = e.to_string();
                peer.stream.refuse(format!("{}: {reason}", Cause::IoError));
                Some((Cause::IoError, reason))
            }
        },
        _ if peer.broken => tunnel_down(),
        None => tunnel_down(),
        Some(Ok(_)) => None,
    };
    Relayed {
        to_peer: local.read,
        from_peer: local.written,
        failed,
    }
}

/// The stream as a relay copies to and from it. A stream the tunnel took
/// down reads as an EOF (`broken`), since a copy that reads an error drops
/// what it holds for the local socket. Once `cut`, writes to the peer wait
/// rather than fail, so they never end the copy toward the local socket.
struct ToPeer<'a> {
    stream: Stream,
    cut: &'a AtomicBool,
    broken: bool,
}

impl AsyncRead for ToPeer<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match ready!(Pin::new(&mut self.stream).poll_read(cx, buf)) {
            Err(e) if Refused::of(&e).is_none() => {
                self.broken = true;
                Poll::Ready(Ok(()))
            }
            read => Poll::Ready(read),
        }
    }
}

impl AsyncWrite for ToPeer<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.cut.load(Ordering::Relaxed) {
            return Poll::Pending;
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        if self.cut.load(Ordering::Relaxed) {
            return Poll::Pending;
        }
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.cut.load(Ordering::Relaxed) {
            return Poll::Pending;
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// A local socket that counts what passes through it, so a relay that fails
/// still reports what it moved, and keeps what it read for a [`Replay`].
struct Counted<'a> {
    inner: &'a mut dyn Socket,
    replay: &'a mut Replay,
    read: u64,
    written: u64,
    /// Set once the peer's EOF has been handed on (the write half shut).
    delivered: &'a AtomicBool,
}

impl AsyncRead for Counted<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        let replay = &mut *this.replay;
        if let Some(kept) = &replay.kept {
            if replay.sent < kept.len() {
                let n = buf.remaining().min(kept.len() - replay.sent);
                buf.put_slice(&kept[replay.sent..replay.sent + n]);
                replay.sent += n;
                this.read += n as u64;
                return Poll::Ready(Ok(()));
            }
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut *this.inner).poll_read(cx, buf))?;
        let fresh = &buf.filled()[before..];
        this.read += fresh.len() as u64;
        if let Some(kept) = &mut replay.kept {
            if kept.len() + fresh.len() > replay.limit {
                replay.kept = None;
            } else {
                kept.extend_from_slice(fresh);
                replay.sent = kept.len();
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Counted<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let n = ready!(Pin::new(&mut *self.inner).poll_write(cx, buf))?;
        self.written += n as u64;
        if n > 0 {
            self.replay.kept = None;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        ready!(Pin::new(&mut *self.inner).poll_shutdown(cx))?;
        self.delivered.store(true, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

/// Map a dial error to a compact class for telemetry.
fn classify_dial_error(e: &anyhow::Error) -> String {
    if e.root_cause().is::<DialTimeout>() {
        return "timeout".to_string();
    }
    if let Some(io) = e.root_cause().downcast_ref::<std::io::Error>() {
        use std::io::ErrorKind::*;
        return match io.kind() {
            ConnectionRefused => "refused",
            TimedOut => "timeout",
            NotFound => "notfound",
            ConnectionReset => "reset",
            PermissionDenied => "denied",
            AddrNotAvailable => "addrunavail",
            _ => "other",
        }
        .to_string();
    }
    "other".to_string()
}

/// Per-forward idle-gated dial-check. Every `interval_ms`, if the forward has
/// had no live connection for `idle_ms` and a session is live, open a
/// `probe:<spec>` stream; the peer dials the target and returns a status
/// payload. Records the result and warns on failure. Adds no traffic while
/// the forward is in use.
async fn idle_probe(
    live: watch::Receiver<Live>,
    dial_spec: String,
    stat: Arc<ForwardStat>,
    cfg: ProbeConfig,
) {
    let idle = ms(cfg.idle_ms);
    let interval = ms(cfg.interval_ms);
    let timeout = ms(cfg.timeout_ms);
    loop {
        tokio::time::sleep(interval).await;
        if !stat.is_idle(idle) {
            continue;
        }
        let Some(route) = live.borrow().session() else {
            continue;
        };
        let mut s = route.mux.open(format!("probe:{dial_spec}")).await;
        drop(route);
        let mut buf = Vec::new();
        let result = match tokio::time::timeout(timeout, s.read_to_end(&mut buf)).await {
            Ok(Ok(_)) => {
                let status = String::from_utf8_lossy(&buf);
                if status.is_empty() {
                    "err:noresponse".to_string()
                } else {
                    status.into_owned()
                }
            }
            Ok(Err(_)) => "err:io".to_string(),
            Err(_) => "err:timeout".to_string(),
        };
        if result == "ok" {
            tracing::debug!("forward probe {dial_spec}: ok");
        } else {
            tracing::warn!(
                "forward probe {dial_spec}: {result} (target unreachable while forward idle)"
            );
        }
        stat.on_probe(&result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MuxConfig;
    use crate::mux::Peer;
    use crate::proto::{Bye, Cause as ProtoCause};
    use crate::secure::SecureChannel;
    use std::time::Duration;
    use tokio::time::timeout;

    async fn mux_pair() -> (Mux, Mux) {
        let server = crate::keys::generate().unwrap();
        let client = crate::keys::generate().unwrap();
        let (a, b) = crate::transport::mem::duplex();
        let (c, s) = tokio::join!(
            SecureChannel::initiator(Box::new(a), &client.private, &server.public, &[]),
            SecureChannel::responder(Box::new(b), &server.private, &client.public, &[]),
        );
        let peer = Peer::like(&MuxConfig::DEFAULT);
        (
            Mux::start(c.unwrap(), true, MuxConfig::DEFAULT, peer),
            Mux::start(s.unwrap(), false, MuxConfig::DEFAULT, peer),
        )
    }

    const BOUND: Duration = Duration::from_secs(5);

    /// A relay on the server side of a fresh pair: `out` is the client's
    /// end of its stream, which has sent one byte, and `local` the relay's
    /// local socket, which holds 16 bytes.
    struct Relaying {
        client: Mux,
        server: Mux,
        out: Stream,
        local: tokio::io::DuplexStream,
        relaying: tokio::task::JoinHandle<Relayed>,
    }

    async fn relaying(cfg: ForwardConfig) -> Relaying {
        let (client, server) = mux_pair().await;
        let mut out = client.open("unix:/x").await;
        out.write_all(b"!").await.unwrap();
        let (_, inbound) = server.accept().await.unwrap();
        let (local, relay_end) = tokio::io::duplex(16);
        let down = server.watch();
        let relaying = tokio::spawn(async move {
            let mut sock: Box<dyn Socket> = Box::new(relay_end);
            relay(&mut *sock, &mut Replay::up_to(0), inbound, down, &cfg).await
        });
        Relaying {
            client,
            server,
            out,
            local,
            relaying,
        }
    }

    impl Relaying {
        /// Sends `n` bytes, and EOF if `eof`, from the client, then ends
        /// the session with a Bye behind them, and waits until the server's
        /// mux is down.
        async fn send_then_end(&mut self, n: usize, eof: bool) {
            self.out.write_all(&vec![7u8; n]).await.unwrap();
            if eof {
                self.out.shutdown().await.unwrap();
            }
            self.client.finish(Some(Bye {
                cause: ProtoCause::Done,
                reason: "done".into(),
            }));
            timeout(BOUND, self.server.closed())
                .await
                .expect("the server's mux stayed up");
        }

        async fn relayed(self) -> Relayed {
            timeout(BOUND, self.relaying)
                .await
                .expect("the relay never ended")
                .unwrap()
        }
    }

    /// A peer that ends the session sends its Bye behind its last bytes:
    /// those still reach a local socket that takes them only after the mux
    /// is down, and then its EOF.
    #[tokio::test]
    async fn bytes_received_before_the_mux_goes_down_reach_the_local_socket() {
        let mut r = relaying(ForwardConfig::DEFAULT).await;
        r.send_then_end(100_000, true).await;
        let mut got = Vec::new();
        timeout(BOUND, r.local.read_to_end(&mut got))
            .await
            .expect("the local socket never got the peer's EOF")
            .unwrap();
        assert_eq!(got.len(), 1 + 100_000);
        assert_eq!(r.relayed().await.from_peer, 1 + 100_000);
    }

    /// Without the peer's EOF too, every byte the peer sent before its Bye
    /// reaches the local socket, which then reads EOF, and the relay says
    /// the tunnel went down.
    #[tokio::test]
    async fn bytes_queued_when_the_mux_goes_down_without_an_eof_all_reach_the_local_socket() {
        let mut r = relaying(ForwardConfig::DEFAULT).await;
        r.send_then_end(100_000, false).await;
        let mut got = Vec::new();
        timeout(BOUND, r.local.read_to_end(&mut got))
            .await
            .expect("the local socket never read EOF")
            .unwrap();
        assert_eq!(got.len(), 1 + 100_000);
        let relayed = r.relayed().await;
        assert_eq!(relayed.from_peer, 1 + 100_000);
        assert_eq!(relayed.failed.map(|f| f.0), Some(Cause::TunnelDown));
    }

    /// A local side still writing after the mux went down does not cut
    /// short the delivery of what the peer sent.
    #[tokio::test]
    async fn a_local_side_still_writing_does_not_end_the_drain() {
        let mut r = relaying(ForwardConfig::DEFAULT).await;
        r.send_then_end(100_000, true).await;
        r.local.write_all(b"x").await.unwrap();
        let mut got = Vec::new();
        timeout(BOUND, r.local.read_to_end(&mut got))
            .await
            .expect("the local socket never got the peer's EOF")
            .unwrap();
        assert_eq!(got.len(), 1 + 100_000);
        assert_eq!(r.relayed().await.from_peer, 1 + 100_000);
    }

    /// A local side that takes nothing ends the drain at
    /// `forward.down_drain_ms`.
    #[tokio::test]
    async fn the_drain_ends_at_down_drain_ms() {
        let cfg = ForwardConfig {
            down_drain_ms: 200,
            ..ForwardConfig::DEFAULT
        };
        let mut r = relaying(cfg).await;
        r.send_then_end(100_000, true).await;
        let downed = std::time::Instant::now();
        let local = r.local;
        let relayed = timeout(BOUND, r.relaying)
            .await
            .expect("the drain never ended")
            .unwrap();
        let took = downed.elapsed();
        assert!(took < Duration::from_millis(1_500), "drained for {took:?}");
        assert_eq!(relayed.failed.map(|f| f.0), Some(Cause::TunnelDown));
        assert!(relayed.from_peer < 100_000, "{}", relayed.from_peer);
        drop(local);
    }

    /// A relay whose local socket fails closes the stream with the cause,
    /// so the peer's writes fail rather than wait for credit that never
    /// comes.
    #[tokio::test]
    async fn a_local_failure_reaches_the_peer() {
        let r = relaying(ForwardConfig::DEFAULT).await;
        let mut out = r.out;
        drop(r.local);
        let relayed = timeout(BOUND, r.relaying)
            .await
            .expect("the relay never ended")
            .unwrap();
        assert_eq!(relayed.failed.map(|f| f.0), Some(Cause::IoError));
        let chunk = vec![0u8; 64 * 1024];
        let err = timeout(BOUND, async {
            loop {
                if let Err(e) = out.write_all(&chunk).await {
                    return e;
                }
            }
        })
        .await
        .expect("the peer's writes never failed");
        let refused = Refused::of(&err).expect("not a refusal");
        assert!(refused.0.starts_with("io_error: "), "{refused}");
        drop((r.client, r.server));
    }

    #[test]
    fn dial_policy_denies_by_default() {
        let p = DialPolicy::parse(&[]).unwrap();
        assert!(!p.allows(&Endpoint::Tcp("127.0.0.1:3000".into())));
        assert!(!p.allows(&Endpoint::Unix("/var/run/docker.sock".into())));
    }

    #[test]
    fn dial_policy_matches_exactly() {
        let p = DialPolicy::parse(&[
            "tcp:127.0.0.1:3000".to_string(),
            " unix:/tmp/chost-sink.sock ".to_string(),
        ])
        .unwrap();
        assert!(p.allows(&Endpoint::Tcp("127.0.0.1:3000".into())));
        assert!(p.allows(&Endpoint::Unix("/tmp/chost-sink.sock".into())));
        // Same service, different spelling: not allowed.
        assert!(!p.allows(&Endpoint::Tcp("localhost:3000".into())));
        assert!(!p.allows(&Endpoint::Tcp("127.0.0.1:3001".into())));
        // No path normalization: traversal to another socket is not a match.
        assert!(!p.allows(&Endpoint::Unix("/tmp/../var/run/docker.sock".into())));
        assert!(!p.allows(&Endpoint::Unix("/tmp/chost-sink.sock/".into())));
        // Kind matters.
        assert!(!p.allows(&Endpoint::Unix("127.0.0.1:3000".into())));
    }

    #[test]
    fn dial_policy_rejects_bad_specs() {
        assert!(DialPolicy::parse(&["docker.sock".to_string()]).is_err());
        assert!(DialPolicy::parse(&["tcp:nohostport".to_string()]).is_err());
    }

    #[test]
    fn parses_unix_to_peer_unix() {
        let f = Forward::parse("unix:/tmp/x.sock => peer:unix:/run/hatch/y.sock").unwrap();
        assert_eq!(f.listen, Endpoint::Unix("/tmp/x.sock".into()));
        assert_eq!(f.dial_on_peer, Endpoint::Unix("/run/hatch/y.sock".into()));
    }

    #[test]
    fn parses_tcp_endpoints() {
        let f = Forward::parse("tcp:127.0.0.1:5432 => peer:tcp:db.internal:5432").unwrap();
        assert_eq!(f.listen, Endpoint::Tcp("127.0.0.1:5432".into()));
        assert_eq!(f.dial_on_peer, Endpoint::Tcp("db.internal:5432".into()));
    }

    #[test]
    fn rejects_missing_arrow() {
        assert!(Forward::parse("unix:/tmp/x.sock unix:/y.sock").is_err());
    }

    #[test]
    fn rejects_missing_peer_prefix() {
        assert!(Forward::parse("unix:/tmp/x.sock => unix:/y.sock").is_err());
    }

    #[test]
    fn rejects_unknown_scheme() {
        assert!(Endpoint::parse("http:/x").is_err());
    }
}
