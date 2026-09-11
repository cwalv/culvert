use std::sync::Arc;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

use crate::mux::Mux;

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
            let listener =
                UnixListener::bind(path).with_context(|| format!("bind unix {path}"))?;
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
/// `dial_on_peer`, and relay bytes until either side closes. Runs for the
/// life of the process (or until every listener errors out).
pub async fn run_listen_side(mux: Arc<Mux>, forwards: Vec<Forward>) -> Result<()> {
    if forwards.is_empty() {
        return Ok(());
    }
    let mut tasks = Vec::with_capacity(forwards.len());
    for fwd in forwards {
        let listener = bind_listener(&fwd.listen).await?;
        let mux = mux.clone();
        let dial_spec = fwd.dial_on_peer.to_spec();
        tasks.push(tokio::spawn(async move {
            loop {
                let sock = match listener.accept().await {
                    Ok(sock) => sock,
                    Err(e) => {
                        tracing::warn!("forward listener accept failed: {e:#}");
                        continue;
                    }
                };
                let mux = mux.clone();
                let dial_spec = dial_spec.clone();
                tokio::spawn(async move {
                    let mut stream = mux.open(dial_spec).await;
                    let mut sock = sock;
                    if let Err(e) = tokio::io::copy_bidirectional(&mut sock, &mut stream).await {
                        tracing::debug!("forward relay ended: {e:#}");
                    }
                });
            }
        }));
    }
    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}

/// Run the accepting side: for every peer-initiated `Open`, dial the
/// requested endpoint locally and relay bytes until either side closes.
/// Returns once the mux itself is torn down (peer disconnected).
pub async fn run_accept_side(mux: Arc<Mux>) -> Result<()> {
    while let Some((dial_spec, mut stream)) = mux.accept().await {
        tokio::spawn(async move {
            let ep = match Endpoint::parse(&dial_spec) {
                Ok(ep) => ep,
                Err(e) => {
                    tracing::warn!("peer requested an unparseable dial spec '{dial_spec}': {e:#}");
                    return;
                }
            };
            let mut sock = match dial(&ep).await {
                Ok(sock) => sock,
                Err(e) => {
                    tracing::warn!("dial {dial_spec} failed: {e:#}");
                    return;
                }
            };
            if let Err(e) = tokio::io::copy_bidirectional(&mut sock, &mut stream).await {
                tracing::debug!("forward relay ended: {e:#}");
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
