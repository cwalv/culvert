//! The `--config` file through the real stack: what it sets takes effect, and
//! differently configured instances coexist in one process.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use clap::Parser;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UnixStream};
use tokio::time::{timeout, Instant};

use culvert::cli::{Cli, Command};
use culvert::config::{Config, MuxConfig};
use culvert::forward::{DialPolicy, Endpoint, Forward};
use culvert::hello::Hello;
use culvert::proto::Frame;
use culvert::secure::SecureChannel;
use culvert::session::SessionConfig;
use culvert::transport::ws::WsClientTransport;
use culvert::{connect, keys, serve};

mod stack;
use stack::quiet;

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

/// Stdout of the culvert binary run with `args`.
async fn culvert(args: &[&str]) -> String {
    let out = timeout(
        BOUND,
        tokio::process::Command::new(env!("CARGO_BIN_EXE_culvert"))
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("culvert did not exit")
    .unwrap();
    assert!(out.status.success(), "culvert {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

#[tokio::test]
async fn config_defaults_output_loads_back_through_a_file() {
    let printed = culvert(&["config", "defaults"]).await;
    assert_eq!(printed, Config::defaults_toml());
    let dir = TempDir::new("defaults");
    let path = dir.write("defaults.toml", &printed);
    assert_eq!(Config::load(Some(&path)).unwrap(), Config::default());
}

#[tokio::test]
async fn config_schema_output_is_the_committed_schema() {
    let printed = culvert(&["config", "schema"]).await;
    assert!(printed == include_str!("../schema/culvert-config.schema.json"));
}

/// Writes `kp`'s private key and `peer`'s public key as `--our-key` /
/// `--peer-pub` files.
fn key_files(dir: &TempDir, kp: &snow::Keypair, peer: &snow::Keypair) -> (PathBuf, PathBuf) {
    (
        dir.write("our.key", &STANDARD.encode(&kp.private)),
        dir.write("peer.pub", &STANDARD.encode(&peer.public)),
    )
}

/// A file's transport setup deadline and `reconnect.enabled = false` reach
/// the client: against a server that never answers, `connect` gives up after
/// the file's 200 ms instead of the default 10 s, and does not redial.
#[tokio::test]
async fn connect_runs_with_its_config_file() {
    let dir = TempDir::new("connect");
    let (our, peer) = key_files(&dir, &keys::generate().unwrap(), &keys::generate().unwrap());
    let path = dir.write(
        "client.toml",
        "[reconnect]\nenabled = false\n\n[transport]\nsetup_timeout_ms = 200\n",
    );
    let mute = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = mute.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let mut conns = Vec::new();
        while let Ok((sock, _)) = mute.accept().await {
            conns.push(sock);
        }
    });

    let cli = Cli::try_parse_from([
        "culvert".as_ref(),
        "connect".as_ref(),
        format!("http://{addr}").as_ref(),
        "--transport".as_ref(),
        "ws".as_ref(),
        "--our-key".as_ref(),
        our.as_os_str(),
        "--peer-pub".as_ref(),
        peer.as_os_str(),
        "--config".as_ref(),
        path.as_os_str(),
    ] as [&std::ffi::OsStr; 11])
    .unwrap();
    let Command::Connect(args) = cli.command else {
        panic!("not connect")
    };
    let err = timeout(
        Duration::from_secs(3),
        connect::run(args, Default::default()),
    )
    .await
    .expect("connect ignored the file's setup deadline or reconnect.enabled")
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("timed out after 200ms"),
        "{err:#}"
    );
    held.abort();
}

/// `connect --take-over` sets `session.take_over` over a file that leaves it
/// off; without the flag the file decides.
#[test]
fn connect_take_over_flag_reaches_the_session() {
    let dir = TempDir::new("take-over");
    let (our, peer) = key_files(&dir, &keys::generate().unwrap(), &keys::generate().unwrap());
    let path = dir.write("client.toml", "[session]\ntake_over = false\n");
    let take_over = |flag: &[&str]| {
        let mut argv: Vec<&std::ffi::OsStr> = vec![
            "culvert".as_ref(),
            "connect".as_ref(),
            "http://x".as_ref(),
            "--our-key".as_ref(),
            our.as_os_str(),
            "--peer-pub".as_ref(),
            peer.as_os_str(),
            "--config".as_ref(),
            path.as_os_str(),
        ];
        argv.extend(flag.iter().map(std::ffi::OsStr::new));
        let Command::Connect(args) = Cli::try_parse_from(argv).unwrap().command else {
            panic!("not connect")
        };
        connect::session_config(&args)
            .unwrap()
            .tuning
            .session
            .take_over
    };
    assert!(take_over(&["--take-over"]));
    assert!(!take_over(&[]));
}

/// `serve` loads its file before binding anything, and rejects a bad key by
/// its path.
#[tokio::test]
async fn serve_rejects_a_bad_config_file_by_key() {
    let dir = TempDir::new("serve");
    let (our, peer) = key_files(&dir, &keys::generate().unwrap(), &keys::generate().unwrap());
    let path = dir.write("server.toml", "[mux]\nkeepalive_ms = 1000\n");
    let cli = Cli::try_parse_from([
        "culvert".as_ref(),
        "serve".as_ref(),
        "--listen".as_ref(),
        "127.0.0.1:0".as_ref(),
        "--our-key".as_ref(),
        our.as_os_str(),
        "--peer-pub".as_ref(),
        peer.as_os_str(),
        "--config".as_ref(),
        path.as_os_str(),
    ] as [&std::ffi::OsStr; 10])
    .unwrap();
    let Command::Serve(args) = cli.command else {
        panic!("not serve")
    };
    let err = timeout(BOUND, serve::run(args, Default::default()))
        .await
        .expect("serve ran despite a bad config file")
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("server.toml") && msg.contains("mux.keepalive_ms"),
        "{msg}"
    );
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
    let cfg = quiet(SessionConfig::new(
        server.private.clone(),
        client.public.clone(),
        vec![forward],
        Arc::new(DialPolicy::default()),
        tuning,
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let link = cfg.tuning.transport.clone();
    tokio::spawn(async move { serve::listen(listener, serve::router("", cfg), &link).await });
    addr
}

/// Completes the handshake announcing liveness; sends only what the caller
/// sends and never reads.
async fn frozen_client(
    addr: SocketAddr,
    server: &snow::Keypair,
    client: &snow::Keypair,
) -> SecureChannel {
    let t = WsClientTransport::connect(&format!("http://{addr}"), &Config::DEFAULT)
        .await
        .unwrap();
    SecureChannel::initiator(
        Box::new(t),
        &client.private,
        &server.public,
        &Hello::ours("ws", MuxConfig::DEFAULT.receive_window_bytes, None).encode(),
    )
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
/// short keepalive / dead-peer pair, each facing a client that pings until its
/// forwarded socket is connected and then freezes: the file's server drops its
/// forwarded socket while the default one still holds its own.
#[tokio::test]
async fn dead_peer_timeout_from_a_file_drops_a_frozen_peer_sooner() {
    timeout(Duration::from_secs(30), async {
        let dir = TempDir::new("dead-peer");
        let path = dir.write(
            "fast.toml",
            "[mux]\nkeepalive_interval_ms = 250\ndead_peer_timeout_ms = 1000\n",
        );
        let fast = Config::load(Some(&path)).unwrap();
        assert_eq!(fast.mux.dead_peer_timeout_ms, 1000);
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
        let mut fast_chan = frozen_client(fast_addr, &server, &client).await;
        let mut fast_sock = {
            let connected = connect_unix(&fast_listen);
            tokio::pin!(connected);
            let ping = Frame::Ping.encode();
            let mut tick = tokio::time::interval(Duration::from_millis(50));
            loop {
                tokio::select! {
                    sock = &mut connected => break sock,
                    _ = tick.tick() => fast_chan.send(&ping).await.unwrap(),
                }
            }
        };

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
