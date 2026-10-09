//! The `--config` file through the real stack: what it sets takes effect, and
//! differently configured instances coexist in one process.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UnixStream};
use tokio::time::{timeout, Instant};

use culvert::cli::{Cli, Command};
use culvert::config::Config;
use culvert::forward::{DialPolicy, Endpoint, Forward};
use culvert::keys;
use culvert::mux;
use culvert::secure::SecureChannel;
use culvert::serve;
use culvert::session::SessionConfig;
use culvert::transport::ws::WsClientTransport;

const BOUND: Duration = Duration::from_secs(5);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!("culvert-cfg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn serve_and_connect_take_a_config_path() {
    let serve = Cli::try_parse_from([
        "culvert",
        "serve",
        "--our-key",
        "k",
        "--peer-pub",
        "p",
        "--config",
        "a.toml",
    ])
    .unwrap();
    let Command::Serve(args) = serve.command else {
        panic!("not serve")
    };
    assert_eq!(args.config.as_deref(), Some(Path::new("a.toml")));

    let connect = Cli::try_parse_from([
        "culvert",
        "connect",
        "http://x",
        "--our-key",
        "k",
        "--peer-pub",
        "p",
        "--config",
        "b.toml",
    ])
    .unwrap();
    let Command::Connect(args) = connect.command else {
        panic!("not connect")
    };
    assert_eq!(args.config.as_deref(), Some(Path::new("b.toml")));
}

#[test]
fn defaults_output_loads_back_through_a_file() {
    let dir = TempDir::new("defaults");
    let path = dir.write("defaults.toml", &Config::defaults_toml());
    assert_eq!(Config::load(Some(&path)).unwrap(), Config::default());
}

#[test]
fn a_bad_file_names_the_file_and_the_key() {
    let dir = TempDir::new("bad");
    let path = dir.write("bad.toml", "[mux]\nkeepalive_interval_ms = 6000\n");
    let msg = format!("{:#}", Config::load(Some(&path)).unwrap_err());
    assert!(msg.contains("bad.toml"), "{msg}");
    assert!(msg.contains("mux.dead_peer_timeout_ms"), "{msg}");
    assert!(msg.contains("mux.keepalive_interval_ms"), "{msg}");
}

/// A server whose only forward listens at `listen`.
async fn spawn_server(
    tuning: Config,
    listen: &Path,
    server: &snow::Keypair,
    client: &snow::Keypair,
) -> SocketAddr {
    let forward = Forward {
        listen: Endpoint::Unix(listen.to_str().unwrap().to_string()),
        dial_on_peer: Endpoint::Unix("/nonexistent/culvert-cfg.sock".into()),
    };
    let cfg = SessionConfig::new(
        server.private.clone(),
        client.public.clone(),
        vec![forward],
        Arc::new(DialPolicy::default()),
        tuning,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, serve::router("", cfg)).await });
    addr
}

/// Completes the handshake announcing liveness, then neither reads nor sends.
async fn frozen_client(
    addr: SocketAddr,
    server: &snow::Keypair,
    client: &snow::Keypair,
) -> SecureChannel {
    let t = WsClientTransport::connect(&format!("http://{addr}"), &Config::DEFAULT)
        .await
        .unwrap();
    SecureChannel::initiator(Box::new(t), &client.private, &server.public, mux::HELLO)
        .await
        .unwrap()
}

async fn connect_unix(path: &Path) -> UnixStream {
    let deadline = Instant::now() + BOUND;
    loop {
        if let Ok(s) = UnixStream::connect(path).await {
            return s;
        }
        assert!(Instant::now() < deadline, "{} never bound", path.display());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Two servers in one process, one on the defaults and one on a file with a
/// short keepalive / dead-peer pair, each facing a frozen client: the file's
/// server drops its forwarded socket while the default one still holds its own.
#[tokio::test]
async fn dead_peer_timeout_from_a_file_drops_a_frozen_peer_sooner() {
    timeout(Duration::from_secs(30), async {
        let dir = TempDir::new("dead-peer");
        let path = dir.write(
            "fast.toml",
            "[mux]\nkeepalive_interval_ms = 100\ndead_peer_timeout_ms = 400\n",
        );
        let fast = Config::load(Some(&path)).unwrap();
        assert_eq!(fast.mux.dead_peer_timeout_ms, 400);
        let default_dead_peer = Duration::from_millis(Config::DEFAULT.mux.dead_peer_timeout_ms);

        let server = keys::generate().unwrap();
        let client = keys::generate().unwrap();
        let fast_listen = dir.path("fast.sock");
        let slow_listen = dir.path("slow.sock");
        let fast_addr = spawn_server(fast, &fast_listen, &server, &client).await;
        let slow_addr = spawn_server(Config::default(), &slow_listen, &server, &client).await;

        let started = Instant::now();
        let _slow_chan = frozen_client(slow_addr, &server, &client).await;
        let slow_sock = connect_unix(&slow_listen).await;
        let _fast_chan = frozen_client(fast_addr, &server, &client).await;
        let mut fast_sock = connect_unix(&fast_listen).await;

        let mut buf = [0u8; 16];
        let read = timeout(BOUND, fast_sock.read(&mut buf))
            .await
            .expect("the file's dead-peer timeout never fired");
        assert!(matches!(read, Ok(0) | Err(_)), "expected EOF, got {read:?}");

        assert!(started.elapsed() < default_dead_peer);
        let mut slow_sock = slow_sock.into_std().unwrap();
        slow_sock.set_nonblocking(true).unwrap();
        match std::io::Read::read(&mut slow_sock, &mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("the default-config server dropped its peer early: {other:?}"),
        }
    })
    .await
    .expect("test timed out");
}
