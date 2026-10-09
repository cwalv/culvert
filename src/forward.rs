use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

use crate::metrics;
use crate::mux::{Mux, Stream};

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

/// Bind a listener for `ep`. For a Unix socket, unlinks a stale path first
/// (a prior unclean shutdown otherwise leaves `AddrInUse`).
pub async fn bind_listener(ep: &Endpoint) -> Result<Listener> {
    match ep {
        Endpoint::Unix(path) => {
            let _ = std::fs::remove_file(path);
            let listener = UnixListener::bind(path).with_context(|| format!("bind unix {path}"))?;
            Ok(Listener::Unix(listener))
        }
        Endpoint::Tcp(hostport) => {
            let listener = TcpListener::bind(hostport)
                .await
                .with_context(|| format!("bind tcp {hostport}"))?;
            Ok(Listener::Tcp(listener))
        }
    }
}

impl Listener {
    pub async fn accept(&self) -> Result<Box<dyn Socket>> {
        match self {
            Listener::Unix(l) => {
                let (sock, _) = l.accept().await.context("accept unix connection")?;
                Ok(Box::new(sock))
            }
            Listener::Tcp(l) => {
                let (sock, _) = l.accept().await.context("accept tcp connection")?;
                Ok(Box::new(sock))
            }
        }
    }
}

/// Connect to `ep`.
pub async fn dial(ep: &Endpoint) -> Result<Box<dyn Socket>> {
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
            Ok(Box::new(sock))
        }
    }
}

/// Run the listening side of every locally-declared `Forward`: for each
/// accepted connection, open a mux stream telling the peer to dial
/// `dial_on_peer`, and relay bytes until either side closes.
///
/// Also records per-forward telemetry (connections, bytes) and, per forward,
/// runs an idle-gated dial-check probe (see [`idle_probe`]).
///
/// The listeners and probes live inside this future rather than in spawned
/// tasks, so dropping it closes the listeners synchronously and the next
/// session can bind the same endpoints immediately.
pub async fn run_listen_side(mux: Arc<Mux>, forwards: Vec<Forward>) -> Result<()> {
    // Callers select! this against the accept side, where the first future to
    // finish ends the session — so with nothing to listen on, pend forever
    // rather than return.
    if forwards.is_empty() {
        std::future::pending::<()>().await;
    }
    spawn_telemetry_logger();
    let mut loops: Vec<Pin<Box<dyn Future<Output = ()> + Send>>> = Vec::new();
    for fwd in forwards {
        let listener = bind_listener(&fwd.listen).await?;
        let dial_spec = fwd.dial_on_peer.to_spec();
        let stat = metrics::registry().forward(&dial_spec);
        // Idle-gated active dial-check: real traffic (on_open/on_close)
        // suppresses it, so it adds traffic only in quiet times.
        if probe_enabled() {
            loops.push(Box::pin(idle_probe(mux.clone(), dial_spec.clone(), stat)));
        }
        let accept = accept_loop(listener, mux.clone(), dial_spec, stat);
        loops.push(Box::pin(accept));
    }
    futures::future::join_all(loops).await;
    Ok(())
}

async fn accept_loop(
    listener: Listener,
    mux: Arc<Mux>,
    dial_spec: String,
    stat: &'static metrics::ForwardStat,
) {
    loop {
        let sock = match listener.accept().await {
            Ok(sock) => sock,
            Err(e) => {
                tracing::warn!("forward listener accept failed: {e:#}");
                continue;
            }
        };
        let stream = mux.open(dial_spec.clone()).await;
        stat.on_open();
        let down = mux.closed();
        tokio::spawn(async move {
            match relay(sock, stream, down).await {
                Ok((to_peer, from_peer)) => stat.on_close(to_peer, from_peer),
                Err(e) => {
                    tracing::debug!("forward relay ended: {e:#}");
                    stat.on_close(0, 0);
                }
            }
        });
    }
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
/// endpoint — the two mean opposite fixes.
pub async fn run_accept_side(mux: Arc<Mux>, policy: Arc<DialPolicy>) -> Result<()> {
    spawn_telemetry_logger();
    while let Some((dial_spec, mut stream)) = mux.accept().await {
        let policy = policy.clone();
        let down = mux.closed();
        tokio::spawn(async move {
            if let Some(real) = dial_spec.strip_prefix("probe:") {
                let status = match Endpoint::parse(real) {
                    Ok(ep) if !policy.allows(&ep) => {
                        tracing::warn!("refused probe of non-allowed endpoint '{real}'");
                        "err:notallowed".to_string()
                    }
                    Ok(ep) => match dial(&ep).await {
                        Ok(_sock) => "ok".to_string(), // reachable; drop sock -> close
                        Err(e) => format!("err:{}", classify_dial_error(&e)),
                    },
                    Err(_) => "err:parse".to_string(),
                };
                let _ = stream.write_all(status.as_bytes()).await;
                let _ = stream.shutdown().await;
                return;
            }
            let ep = match Endpoint::parse(&dial_spec) {
                Ok(ep) => ep,
                Err(e) => {
                    tracing::warn!("peer requested an unparseable dial spec '{dial_spec}': {e:#}");
                    return;
                }
            };
            if !policy.allows(&ep) {
                // One shared stat, not one per requested spec: a peer choosing
                // arbitrary specs must not grow the registry.
                tracing::warn!("refused dial of non-allowed endpoint '{dial_spec}'");
                metrics::registry().forward("notallowed").on_dial_failure("notallowed");
                return;
            }
            let stat = metrics::registry().forward(&dial_spec);
            let sock = match dial(&ep).await {
                Ok(sock) => sock,
                Err(e) => {
                    let reason = classify_dial_error(&e);
                    tracing::warn!("dial {dial_spec} failed: {e:#}");
                    stat.on_dial_failure(&reason);
                    return;
                }
            };
            if let Err(e) = relay(sock, stream, down).await {
                tracing::debug!("forward relay ended: {e:#}");
            }
        });
    }
    Ok(())
}

/// Copies both ways until both directions finish or the mux goes down; either
/// way the local socket is dropped on return.
async fn relay(
    mut sock: Box<dyn Socket>,
    mut stream: Stream,
    down: impl Future<Output = ()>,
) -> std::io::Result<(u64, u64)> {
    tokio::select! {
        copied = tokio::io::copy_bidirectional(&mut sock, &mut stream) => copied,
        () = down => Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "tunnel down")),
    }
}

fn env_secs(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Idle dial-check probing is on by default; `CULVERT_PROBE=0` disables it.
fn probe_enabled() -> bool {
    std::env::var("CULVERT_PROBE")
        .map(|v| v != "0")
        .unwrap_or(true)
}

/// Map a dial error to a compact class for telemetry.
fn classify_dial_error(e: &anyhow::Error) -> String {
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

/// Per-forward idle-gated dial-check. Every `CULVERT_PROBE_INTERVAL_SECS`, if the
/// forward has had no live connection for `CULVERT_PROBE_IDLE_SECS`, open a
/// `probe:<spec>` stream; the peer dials the target and returns a status payload.
/// Records the result and warns on failure. Adds no traffic while the forward is
/// in use.
async fn idle_probe(mux: Arc<Mux>, dial_spec: String, stat: &'static metrics::ForwardStat) {
    let idle = Duration::from_secs(env_secs("CULVERT_PROBE_IDLE_SECS", 60));
    let interval = Duration::from_secs(env_secs("CULVERT_PROBE_INTERVAL_SECS", 20).max(1));
    let timeout = Duration::from_secs(env_secs("CULVERT_PROBE_TIMEOUT_SECS", 10).max(1));
    {
        loop {
            tokio::time::sleep(interval).await;
            if !stat.is_idle(idle) {
                continue;
            }
            let mut s = mux.open(format!("probe:{dial_spec}")).await;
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
}

/// Start the periodic per-forward telemetry logger once per process.
fn spawn_telemetry_logger() {
    use std::sync::OnceLock;
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return; // already started
    }
    let secs = env_secs("CULVERT_TELEMETRY_SECS", 60);
    if secs == 0 {
        return;
    }
    tokio::spawn(async move {
        let period = Duration::from_secs(secs);
        loop {
            tokio::time::sleep(period).await;
            for (spec, summary) in metrics::registry().all() {
                tracing::info!(forward = %spec, "telemetry: {summary}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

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
