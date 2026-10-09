//! The real stack in one process for the integration tests: keys, a
//! `serve::router` server, client sessions as `culvert connect` runs them,
//! and local echo endpoints.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

use culvert::config::Config;
use culvert::events::Events;
use culvert::forward::{DialPolicy, Endpoint, Forward};
use culvert::keys;
use culvert::serve;
use culvert::session::{self, Role, SessionConfig};
use culvert::transport::http::{HttpClientTransport, HttpDialer};
use culvert::transport::reliable::{Dialer, LinkSink, LinkSource};
use culvert::transport::ws::WsClientTransport;
use culvert::transport::Transport;

pub const BOUND: Duration = Duration::from_secs(5);

pub struct Fixture {
    pub dir: PathBuf,
    pub server: snow::Keypair,
    pub client: snow::Keypair,
}

impl Fixture {
    pub fn new(name: &str) -> Fixture {
        let dir = std::env::temp_dir().join(format!("culvert-live-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Fixture {
            dir,
            server: keys::generate().unwrap(),
            client: keys::generate().unwrap(),
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn server_cfg(&self, forwards: Vec<Forward>, allow: &[&Path]) -> SessionConfig {
        quiet(SessionConfig::new(
            self.server.private.clone(),
            self.client.public.clone(),
            forwards,
            policy(allow),
            Config::default(),
        ))
    }

    pub fn client_cfg(&self, forwards: Vec<Forward>, allow: &[&Path]) -> SessionConfig {
        quiet(SessionConfig::new(
            self.client.private.clone(),
            self.server.public.clone(),
            forwards,
            policy(allow),
            Config::default(),
        ))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `cfg` with its event lines discarded rather than written to the test
/// output; subscribers still see every event.
pub fn quiet(mut cfg: SessionConfig) -> SessionConfig {
    cfg.events = Arc::new(Events::to(std::io::sink()));
    cfg
}

pub fn policy(allow: &[&Path]) -> Arc<DialPolicy> {
    let specs: Vec<String> = allow
        .iter()
        .map(|p| format!("unix:{}", p.display()))
        .collect();
    Arc::new(DialPolicy::parse(&specs).unwrap())
}

pub fn unix(p: &Path) -> Endpoint {
    Endpoint::Unix(p.to_str().unwrap().to_string())
}

pub fn unix_forward(listen: &Path, dial_on_peer: &Path) -> Forward {
    Forward {
        listen: unix(listen),
        dial_on_peer: unix(dial_on_peer),
    }
}

pub async fn spawn_server(cfg: SessionConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let link = cfg.tuning.transport.clone();
    tokio::spawn(async move { serve::listen(listener, serve::router("", cfg), &link).await });
    addr
}

#[derive(Clone, Copy)]
pub enum Kind {
    Ws,
    Sse,
    /// SSE whose every POST takes this much longer, like a distant egress proxy.
    SlowSse(Duration),
}

/// A client session as `culvert connect` runs one, minus the reconnect loop.
pub fn spawn_client(url: String, kind: Kind, cfg: SessionConfig) -> JoinHandle<anyhow::Result<()>> {
    tokio::spawn(async move {
        let t: Box<dyn Transport> = match kind {
            Kind::Ws => Box::new(WsClientTransport::connect(&url, &cfg.tuning).await?),
            Kind::Sse => Box::new(HttpClientTransport::connect(&url, &cfg.tuning).await?),
            Kind::SlowSse(delay) => {
                let inner = HttpDialer::new(&url, &cfg.tuning)?;
                Box::new(
                    HttpClientTransport::over_dialer(
                        Arc::new(SlowPost { inner, delay }),
                        &cfg.tuning,
                    )
                    .await?,
                )
            }
        };
        let mux = session::establish(t, &cfg, Role::Initiator).await?;
        session::run(mux, &cfg, cfg.role, std::future::pending()).await
    })
}

pub struct SlowPost {
    inner: HttpDialer,
    delay: Duration,
}

#[async_trait]
impl Dialer for SlowPost {
    async fn dial(&self, ack: u64) -> anyhow::Result<(Box<dyn LinkSink>, Box<dyn LinkSource>)> {
        let (inner, source) = self.inner.dial(ack).await?;
        let delay = self.delay;
        Ok((Box::new(SlowSink { inner, delay }), source))
    }
}

pub struct SlowSink {
    inner: Box<dyn LinkSink>,
    delay: Duration,
}

#[async_trait]
impl LinkSink for SlowSink {
    fn batch_bytes(&self) -> Option<usize> {
        self.inner.batch_bytes()
    }
    async fn send(&mut self, body: Vec<u8>) -> anyhow::Result<()> {
        tokio::time::sleep(self.delay).await;
        self.inner.send(body).await
    }
}

/// Echoes every connection; reports each connection's end (EOF or error).
pub fn echo_server(path: &Path) -> mpsc::UnboundedReceiver<()> {
    let listener = UnixListener::bind(path).unwrap();
    let (ended_tx, ended_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let ended_tx = ended_tx.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = ended_tx.send(());
            });
        }
    });
    ended_rx
}

pub async fn wait_for_path(path: &Path) {
    let deadline = Instant::now() + BOUND;
    while !path.exists() {
        assert!(Instant::now() < deadline, "{} never bound", path.display());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub async fn connect_unix(path: &Path) -> UnixStream {
    wait_for_path(path).await;
    let deadline = Instant::now() + BOUND;
    loop {
        match UnixStream::connect(path).await {
            Ok(s) => return s,
            Err(e) => assert!(Instant::now() < deadline, "connect {}: {e}", path.display()),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub async fn connect_tcp(addr: &str) -> TcpStream {
    let deadline = Instant::now() + BOUND;
    loop {
        match TcpStream::connect(addr).await {
            Ok(s) => return s,
            Err(e) => assert!(Instant::now() < deadline, "connect {addr}: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub async fn assert_echo<S: AsyncRead + AsyncWrite + Unpin>(sock: &mut S, msg: &[u8]) {
    sock.write_all(msg).await.unwrap();
    let mut got = vec![0u8; msg.len()];
    timeout(BOUND, sock.read_exact(&mut got))
        .await
        .expect("echo timed out")
        .expect("echo read");
    assert_eq!(got, msg);
}

/// The local end of a forwarded connection must see EOF within `within`, and
/// writing to it afterwards must fail rather than vanish.
pub async fn assert_closed<S: AsyncRead + AsyncWrite + Unpin>(sock: &mut S, within: Duration) {
    let mut buf = [0u8; 64];
    match timeout(within, sock.read(&mut buf)).await {
        Err(_) => panic!("forwarded socket still open after {within:?}"),
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("unexpected {n} bytes instead of EOF"),
    }
    let mut failed = false;
    for _ in 0..5 {
        if sock.write_all(b"late").await.is_err() {
            failed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(failed, "write after the drop was silently accepted");
}

pub async fn assert_ended(ended: &mut mpsc::UnboundedReceiver<()>, within: Duration, what: &str) {
    timeout(within, ended.recv())
        .await
        .unwrap_or_else(|_| panic!("{what}: still open after {within:?}"))
        .expect("echo server gone");
}

/// Log lines at INFO and above emitted on this thread from `capture` until
/// the value drops: every task of a current-thread test runtime.
pub struct Logs {
    buf: Arc<std::sync::Mutex<Vec<u8>>>,
    _guard: tracing::subscriber::DefaultGuard,
}

#[derive(Clone)]
struct LogWriter(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogWriter {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> LogWriter {
        self.clone()
    }
}

impl Logs {
    pub fn capture() -> Logs {
        let buf = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(LogWriter(buf.clone()))
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .finish();
        Logs {
            buf,
            _guard: tracing::subscriber::set_default(subscriber),
        }
    }

    pub fn lines(&self) -> Vec<String> {
        let text = String::from_utf8_lossy(&self.buf.lock().unwrap()).into_owned();
        text.lines().map(String::from).collect()
    }

    /// Lines containing every one of `parts`.
    pub fn matching(&self, parts: &[&str]) -> Vec<String> {
        self.lines()
            .into_iter()
            .filter(|line| parts.iter().all(|p| line.contains(p)))
            .collect()
    }
}
