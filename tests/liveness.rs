//! Session liveness through the real stack (`serve::router`, the ws/sse
//! client transports, `session::establish`/`run`, the forwarder), with a
//! [`FaultProxy`] standing in for the egress proxy and the route behind it.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

use culvert::config::{ms, Config, MuxConfig};
use culvert::faultproxy::{CloseReason, Event, FaultProxy};
use culvert::forward::{DialPolicy, Endpoint, Forward};
use culvert::hello::Hello;
use culvert::keys;
use culvert::proto::{Frame, StreamId};
use culvert::secure::SecureChannel;
use culvert::serve;
use culvert::session::{self, Role, SessionConfig};
use culvert::transport::http::{HttpClientTransport, HttpDialer};
use culvert::transport::reliable::{Dialer, LinkSink, LinkSource};
use culvert::transport::ws::{ws_router, WsClientTransport, WsServerTransport};
use culvert::transport::Transport;

const TEST_TIMEOUT: Duration = Duration::from_secs(30);
const FAST: MuxConfig = MuxConfig {
    keepalive_interval_ms: 200,
    dead_peer_timeout_ms: 1_000,
    ..MuxConfig::DEFAULT
};
const BOUND: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

struct Fixture {
    dir: PathBuf,
    server: snow::Keypair,
    client: snow::Keypair,
}

impl Fixture {
    fn new(name: &str) -> Fixture {
        let dir = std::env::temp_dir().join(format!("culvert-live-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Fixture {
            dir,
            server: keys::generate().unwrap(),
            client: keys::generate().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn server_cfg(&self, forwards: Vec<Forward>, allow: &[&Path]) -> SessionConfig {
        SessionConfig::new(
            self.server.private.clone(),
            self.client.public.clone(),
            forwards,
            policy(allow),
            Config::default(),
        )
    }

    fn client_cfg(&self, forwards: Vec<Forward>, allow: &[&Path]) -> SessionConfig {
        SessionConfig::new(
            self.client.private.clone(),
            self.server.public.clone(),
            forwards,
            policy(allow),
            Config::default(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn policy(allow: &[&Path]) -> Arc<DialPolicy> {
    let specs: Vec<String> = allow
        .iter()
        .map(|p| format!("unix:{}", p.display()))
        .collect();
    Arc::new(DialPolicy::parse(&specs).unwrap())
}

fn unix(p: &Path) -> Endpoint {
    Endpoint::Unix(p.to_str().unwrap().to_string())
}

fn unix_forward(listen: &Path, dial_on_peer: &Path) -> Forward {
    Forward {
        listen: unix(listen),
        dial_on_peer: unix(dial_on_peer),
    }
}

async fn spawn_server(cfg: SessionConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let link = cfg.tuning.transport.clone();
    tokio::spawn(async move { serve::listen(listener, serve::router("", cfg), &link).await });
    addr
}

#[derive(Clone, Copy)]
enum Kind {
    Ws,
    Sse,
    /// SSE whose every POST takes this much longer, like a distant egress proxy.
    SlowSse(Duration),
}

/// A client session as `culvert connect` runs one, minus the reconnect loop.
fn spawn_client(url: String, kind: Kind, cfg: SessionConfig) -> JoinHandle<anyhow::Result<()>> {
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
        session::run(mux, &cfg, std::future::pending()).await
    })
}

struct SlowPost {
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

struct SlowSink {
    inner: Box<dyn LinkSink>,
    delay: Duration,
}

#[async_trait]
impl LinkSink for SlowSink {
    async fn send(&mut self, segment: Vec<u8>) -> anyhow::Result<()> {
        tokio::time::sleep(self.delay).await;
        self.inner.send(segment).await
    }
}

/// Echoes every connection; reports each connection's end (EOF or error).
fn echo_server(path: &Path) -> mpsc::UnboundedReceiver<()> {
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

async fn wait_for_path(path: &Path) {
    let deadline = Instant::now() + BOUND;
    while !path.exists() {
        assert!(Instant::now() < deadline, "{} never bound", path.display());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn connect_unix(path: &Path) -> UnixStream {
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

async fn connect_tcp(addr: &str) -> TcpStream {
    let deadline = Instant::now() + BOUND;
    loop {
        match TcpStream::connect(addr).await {
            Ok(s) => return s,
            Err(e) => assert!(Instant::now() < deadline, "connect {addr}: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn assert_echo<S: AsyncRead + AsyncWrite + Unpin>(sock: &mut S, msg: &[u8]) {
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
async fn assert_closed<S: AsyncRead + AsyncWrite + Unpin>(sock: &mut S, within: Duration) {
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

async fn assert_ended(ended: &mut mpsc::UnboundedReceiver<()>, within: Duration, what: &str) {
    timeout(within, ended.recv())
        .await
        .unwrap_or_else(|_| panic!("{what}: still open after {within:?}"))
        .expect("echo server gone");
}

// ---------------------------------------------------------------------------
// 1. A dropped link closes every forwarded socket
// ---------------------------------------------------------------------------

#[tokio::test]
async fn link_drop_closes_forwarded_sockets_on_both_sides() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("drop");
        let echo = fx.path("echo.sock");
        let local = fx.path("local.sock");
        let mut echo_ended = echo_server(&echo);

        let server = spawn_server(fx.server_cfg(vec![], &[&echo])).await;
        let proxy = FaultProxy::start(server).await.unwrap();
        let client = spawn_client(
            proxy.url(),
            Kind::Ws,
            fx.client_cfg(vec![unix_forward(&local, &echo)], &[]),
        );

        let mut sock = connect_unix(&local).await;
        assert_echo(&mut sock, b"before the drop").await;

        proxy.cut();

        assert_closed(&mut sock, BOUND).await;
        assert_ended(&mut echo_ended, BOUND, "server-side forwarded socket").await;
        assert!(
            timeout(BOUND, client).await.is_ok(),
            "client session outlived its link"
        );
    })
    .await
    .expect("test timed out");
}

/// The far service says its piece and closes; the local app reads to EOF but
/// keeps its socket. A drop must still close that socket, so the app's next
/// write fails instead of vanishing.
#[tokio::test]
async fn link_drop_closes_a_half_closed_forward() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("half-closed");
        let bye = fx.path("bye.sock");
        let local = fx.path("local.sock");
        let service = UnixListener::bind(&bye).unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = service.accept().await {
                let _ = sock.write_all(b"bye").await;
            }
        });

        let server = spawn_server(fx.server_cfg(vec![], &[&bye])).await;
        let proxy = FaultProxy::start(server).await.unwrap();
        let client = spawn_client(
            proxy.url(),
            Kind::Ws,
            fx.client_cfg(vec![unix_forward(&local, &bye)], &[]),
        );

        let mut sock = connect_unix(&local).await;
        let mut got = Vec::new();
        timeout(BOUND, sock.read_to_end(&mut got))
            .await
            .expect("service reply")
            .unwrap();
        assert_eq!(got, b"bye");

        proxy.cut();
        assert!(
            timeout(BOUND, client).await.is_ok(),
            "client session outlived its link"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            sock.write_all(b"late").await.is_err(),
            "first write after the drop was silently accepted"
        );
    })
    .await
    .expect("test timed out");
}

// ---------------------------------------------------------------------------
// 2. Dead-peer detection
// ---------------------------------------------------------------------------

/// A frozen link (no FIN, no RST, nothing delivered) closes the forwarded
/// sockets on both sides once the peer has been silent for the dead-peer
/// timeout: not before, since the last ping may have landed just before the
/// freeze, and not much after.
async fn frozen_link_is_detected_within_the_dead_peer_bound(kind: Kind, name: &str) {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new(name);
        let echo = fx.path("echo.sock");
        let local = fx.path("local.sock");
        let mut echo_ended = echo_server(&echo);

        let mut server_cfg = fx.server_cfg(vec![], &[&echo]);
        server_cfg.tuning.mux = FAST;
        let server = spawn_server(server_cfg).await;
        let proxy = FaultProxy::start(server).await.unwrap();
        let mut client_cfg = fx.client_cfg(vec![unix_forward(&local, &echo)], &[]);
        client_cfg.tuning.mux = FAST;
        let client = spawn_client(proxy.url(), kind, client_cfg);

        let mut sock = connect_unix(&local).await;
        assert_echo(&mut sock, b"before the freeze").await;

        proxy.freeze();
        let frozen_at = Instant::now();
        let earliest = ms(FAST.dead_peer_timeout_ms - FAST.keepalive_interval_ms);
        let latest = ms(FAST.dead_peer_timeout_ms) + Duration::from_secs(1);

        let client_side = async {
            assert_closed(&mut sock, latest).await;
            frozen_at.elapsed()
        };
        let server_side = async {
            assert_ended(&mut echo_ended, latest, "server-side forwarded socket").await;
            frozen_at.elapsed()
        };
        let (client_after, server_after) = tokio::join!(client_side, server_side);
        for (side, after) in [("client", client_after), ("server", server_after)] {
            assert!(
                after >= earliest,
                "{side} side closed {after:?} after the freeze, before the dead-peer bound"
            );
        }
        assert!(
            timeout(BOUND, client).await.is_ok(),
            "client session outlived a dead link"
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn frozen_ws_link_is_detected_within_the_dead_peer_bound() {
    frozen_link_is_detected_within_the_dead_peer_bound(Kind::Ws, "frozen-ws").await;
}

#[tokio::test]
async fn frozen_sse_link_is_detected_within_the_dead_peer_bound() {
    frozen_link_is_detected_within_the_dead_peer_bound(Kind::Sse, "frozen-sse").await;
}

/// Uploading faster than the POSTs drain must not starve the SSE down
/// stream: the server's pings and credit keep arriving, so a live server is
/// never declared dead.
#[tokio::test]
async fn sse_session_survives_a_sustained_upload_over_slow_posts() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("slow-post");
        let echo = fx.path("echo.sock");
        let local = fx.path("local.sock");
        let _echo_ended = echo_server(&echo);

        let mut server_cfg = fx.server_cfg(vec![], &[&echo]);
        server_cfg.tuning.mux = FAST;
        let server = spawn_server(server_cfg).await;
        let mut client_cfg = fx.client_cfg(vec![unix_forward(&local, &echo)], &[]);
        client_cfg.tuning.mux = FAST;
        let client = spawn_client(
            format!("http://{server}"),
            Kind::SlowSse(Duration::from_millis(15)),
            client_cfg,
        );

        let mut sock = connect_unix(&local).await;
        assert_echo(&mut sock, b"warm up").await;
        tokio::time::sleep(ms(FAST.keepalive_interval_ms) * 3).await;

        const WRITES: usize = 300;
        const SIZE: usize = 200;
        let (mut rd, mut wr) = sock.into_split();
        let writer = tokio::spawn(async move {
            for i in 0..WRITES {
                wr.write_all(&[i as u8; SIZE]).await?;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            std::io::Result::Ok(wr)
        });
        let mut got = vec![0u8; WRITES * SIZE];
        timeout(Duration::from_secs(20), rd.read_exact(&mut got))
            .await
            .expect("echo stalled")
            .expect("forward closed mid-upload: a live server was declared dead");
        for (i, chunk) in got.chunks(SIZE).enumerate() {
            assert!(chunk.iter().all(|&b| b == i as u8), "chunk {i} corrupted");
        }
        writer.await.unwrap().unwrap();
        assert!(!client.is_finished(), "client session ended mid-upload");
        client.abort();
    })
    .await
    .expect("test timed out");
}

/// The client completes the handshake announcing liveness, then freezes
/// before it ever pings: it neither reads nor sends, but its connection stays
/// open.
#[tokio::test]
async fn frozen_client_is_detected_by_server() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("frozen-client");
        let server_side = fx.path("server-side.sock");
        let mut cfg = fx.server_cfg(vec![unix_forward(&server_side, &fx.path("absent"))], &[]);
        cfg.tuning.mux = FAST;
        let server = spawn_server(cfg).await;

        let t = WsClientTransport::connect(&format!("http://{server}"), &Config::DEFAULT)
            .await
            .unwrap();
        let chan = SecureChannel::initiator(
            Box::new(t),
            &fx.client.private,
            &fx.server.public,
            &Hello::ours("ws", MuxConfig::DEFAULT.receive_window_bytes).encode(),
        )
        .await
        .unwrap();

        let mut sock = connect_unix(&server_side).await;
        assert_closed(&mut sock, BOUND).await;
        drop(chan);
    })
    .await
    .expect("test timed out");
}

/// The server completes the handshake announcing liveness, then freezes
/// before it ever pings.
#[tokio::test]
async fn frozen_server_is_detected_by_client() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("frozen-server");
        let local = fx.path("local.sock");
        let server_priv = fx.server.private.clone();
        let client_pub = fx.client.public.clone();
        let router = ws_router(&Config::DEFAULT, move |t: WsServerTransport| {
            let server_priv = server_priv.clone();
            let client_pub = client_pub.clone();
            async move {
                let chan = SecureChannel::responder(
                    Box::new(t),
                    &server_priv,
                    &client_pub,
                    &Hello::ours("ws", MuxConfig::DEFAULT.receive_window_bytes).encode(),
                )
                .await
                .unwrap();
                std::future::pending::<()>().await;
                drop(chan);
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });

        let mut cfg = fx.client_cfg(vec![unix_forward(&local, &fx.path("absent"))], &[]);
        cfg.tuning.mux = FAST;
        let client = spawn_client(format!("http://{addr}"), Kind::Ws, cfg);

        let mut sock = connect_unix(&local).await;
        assert_closed(&mut sock, BOUND).await;
        assert!(
            timeout(BOUND, client).await.is_ok(),
            "client session outlived a frozen server"
        );
    })
    .await
    .expect("test timed out");
}

/// Plays a pre-liveness peer at the frame level: an empty handshake payload,
/// no pings, and every `Data` echoed back with the credit for it.
async fn old_peer_echo(chan: SecureChannel) {
    let (mut tx, mut rx) = chan.into_split();
    while let Ok(Some(bytes)) = rx.recv().await {
        if let Ok(Frame::Data { id, bytes }) = Frame::decode(&bytes) {
            let credit = Frame::Credit {
                id,
                bytes: bytes.len() as u32,
            };
            if tx.send(&credit.encode()).await.is_err()
                || tx.send(&Frame::Data { id, bytes }.encode()).await.is_err()
            {
                return;
            }
        }
    }
}

/// A pre-liveness client (the b394fb3 one) forwards real traffic, never
/// pings, and idles past the timeout: the server keeps its session.
#[tokio::test]
async fn client_without_hello_is_not_timed_out() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("old-client");
        let echo = fx.path("echo.sock");
        let _echo_ended = echo_server(&echo);
        let mut cfg = fx.server_cfg(vec![], &[&echo]);
        cfg.tuning.mux = FAST;
        let server = spawn_server(cfg).await;

        let t = WsClientTransport::connect(&format!("http://{server}"), &Config::DEFAULT)
            .await
            .unwrap();
        let chan =
            SecureChannel::initiator(Box::new(t), &fx.client.private, &fx.server.public, &[])
                .await
                .unwrap();
        let (mut tx, mut rx) = chan.into_split();
        let (data_tx, mut data_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Ok(Some(bytes)) = rx.recv().await {
                if let Ok(Frame::Data { bytes, .. }) = Frame::decode(&bytes) {
                    let _ = data_tx.send(bytes);
                }
            }
        });

        let id: StreamId = 1;
        let open = Frame::Open {
            id,
            dial: format!("unix:{}", echo.display()),
        };
        tx.send(&open.encode()).await.unwrap();
        let mut echo_once = async |msg: &[u8]| {
            let data = Frame::Data {
                id,
                bytes: msg.to_vec(),
            };
            tx.send(&data.encode())
                .await
                .expect("session was torn down");
            let echoed = timeout(BOUND, data_rx.recv())
                .await
                .expect("no echo: session was torn down")
                .unwrap();
            assert_eq!(echoed, msg);
            let credit = Frame::Credit {
                id,
                bytes: msg.len() as u32,
            };
            tx.send(&credit.encode()).await.unwrap();
        };

        echo_once(b"before idling").await;
        tokio::time::sleep(ms(FAST.dead_peer_timeout_ms) * 4).await;
        echo_once(b"after idling").await;
    })
    .await
    .expect("test timed out");
}

/// A pre-liveness server (the 13a38ed one) echoes real traffic, never pings
/// and ignores the client's pings: the client keeps its session.
#[tokio::test]
async fn client_keeps_a_server_without_hello() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("old-server");
        let local = fx.path("local.sock");
        let server_priv = fx.server.private.clone();
        let client_pub = fx.client.public.clone();
        let router = ws_router(&Config::DEFAULT, move |t: WsServerTransport| {
            let server_priv = server_priv.clone();
            let client_pub = client_pub.clone();
            async move {
                let chan = SecureChannel::responder(Box::new(t), &server_priv, &client_pub, &[])
                    .await
                    .unwrap();
                old_peer_echo(chan).await;
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });

        let mut cfg = fx.client_cfg(vec![unix_forward(&local, &fx.path("remote"))], &[]);
        cfg.tuning.mux = FAST;
        let client = spawn_client(format!("http://{addr}"), Kind::Ws, cfg);

        let mut sock = connect_unix(&local).await;
        assert_echo(&mut sock, b"before idling").await;
        tokio::time::sleep(ms(FAST.dead_peer_timeout_ms) * 4).await;
        assert_echo(&mut sock, b"after idling").await;
        assert!(
            !client.is_finished(),
            "client gave up on a server without hello"
        );
        client.abort();
    })
    .await
    .expect("test timed out");
}

// ---------------------------------------------------------------------------
// 3. A new session from the peer key supersedes the old one
// ---------------------------------------------------------------------------

#[tokio::test]
async fn second_session_from_same_key_takes_over() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("takeover");
        let echo = fx.path("echo.sock");
        let _echo_ended = echo_server(&echo);
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let listen = format!("127.0.0.1:{port}");
        let forward = Forward {
            listen: Endpoint::Tcp(listen.clone()),
            dial_on_peer: unix(&echo),
        };
        let server = spawn_server(fx.server_cfg(vec![forward], &[])).await;
        let url = format!("http://{server}");

        let first = spawn_client(url.clone(), Kind::Ws, fx.client_cfg(vec![], &[&echo]));
        let mut old_conn = connect_tcp(&listen).await;
        assert_echo(&mut old_conn, b"via the first session").await;

        let second = spawn_client(url, Kind::Ws, fx.client_cfg(vec![], &[&echo]));

        assert!(
            timeout(BOUND, first).await.is_ok(),
            "the superseded session is still running"
        );
        assert_closed(&mut old_conn, BOUND).await;
        let mut new_conn = connect_tcp(&listen).await;
        assert_echo(&mut new_conn, b"via the second session").await;
        assert!(
            !second.is_finished(),
            "the newest session must own the forward"
        );
    })
    .await
    .expect("test timed out");
}

/// Connections that never authenticate (no handshake over /ws or /poll, or
/// a handshake with the wrong key) end without touching the live session.
#[tokio::test]
async fn unauthenticated_connections_do_not_take_over() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("no-takeover");
        let echo = fx.path("echo.sock");
        let server_side = fx.path("server-side.sock");
        let _echo_ended = echo_server(&echo);
        let mut cfg = fx.server_cfg(vec![unix_forward(&server_side, &echo)], &[]);
        cfg.tuning.session.handshake_timeout_ms = 1_000;
        let server = spawn_server(cfg).await;
        let url = format!("http://{server}");

        let client = spawn_client(url.clone(), Kind::Ws, fx.client_cfg(vec![], &[&echo]));
        let mut conn = connect_unix(&server_side).await;
        assert_echo(&mut conn, b"before the intruders").await;

        let (mut mute_ws, _) = tokio_tungstenite::connect_async(format!("ws://{server}/ws"))
            .await
            .unwrap();
        let mute_poll = reqwest::get(format!("{url}/poll?sid=intruder&ack=0"))
            .await
            .unwrap();
        assert!(mute_poll.status().is_success());
        let mut mute_poll = mute_poll.bytes_stream();
        let impostor = keys::generate().unwrap();
        let t = WsClientTransport::connect(&url, &Config::DEFAULT)
            .await
            .unwrap();
        let mut wrong_key = SecureChannel::initiator(
            Box::new(t),
            &impostor.private,
            &fx.server.public,
            &Hello::ours("ws", MuxConfig::DEFAULT.receive_window_bytes).encode(),
        )
        .await
        .unwrap();

        timeout(BOUND, async {
            while let Ok(Some(_)) = wrong_key.recv().await {}
        })
        .await
        .expect("wrong-key session still open");
        timeout(BOUND, async {
            while let Some(Ok(msg)) = mute_ws.next().await {
                if msg.is_close() {
                    break;
                }
            }
        })
        .await
        .expect("mute /ws still open");
        timeout(BOUND, async {
            while let Some(Ok(_)) = mute_poll.next().await {}
        })
        .await
        .expect("mute /poll still open");

        assert_echo(&mut conn, b"after the intruders").await;
        assert!(!client.is_finished(), "an intruder ended the live session");
        client.abort();
    })
    .await
    .expect("test timed out");
}

// ---------------------------------------------------------------------------
// 4. SSE resume against a restarted server
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sse_resume_after_server_restart_starts_fresh() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("restart");
        let echo = fx.path("echo.sock");
        let local = fx.path("local.sock");
        let _echo_ended = echo_server(&echo);

        let before = spawn_server(fx.server_cfg(vec![], &[&echo])).await;
        let after = spawn_server(fx.server_cfg(vec![], &[&echo])).await;
        let proxy = FaultProxy::start(before).await.unwrap();
        let cfg = fx.client_cfg(vec![unix_forward(&local, &echo)], &[]);

        let client = spawn_client(proxy.url(), Kind::Sse, cfg.clone());
        let mut sock = connect_unix(&local).await;
        assert_echo(&mut sock, b"before the restart").await;

        proxy.retarget(after);
        proxy.cut();

        // Well under the keepalive timeout: the refusal ends it, not silence.
        let quick = Duration::from_secs(3);
        assert!(
            timeout(quick, client).await.is_ok(),
            "client stayed wedged resuming a session the server no longer has"
        );
        assert_closed(&mut sock, quick).await;

        let _fresh = spawn_client(proxy.url(), Kind::Sse, cfg);
        let mut sock = connect_unix(&local).await;
        assert_echo(&mut sock, b"after the restart").await;
    })
    .await
    .expect("test timed out");
}

// ---------------------------------------------------------------------------
// 5. Handshake deadline
// ---------------------------------------------------------------------------

#[tokio::test]
async fn server_drops_a_peer_that_never_completes_the_handshake() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("mute-client");
        let mut cfg = fx.server_cfg(vec![], &[]);
        cfg.tuning.session.handshake_timeout_ms = 1_000;
        let server = spawn_server(cfg).await;

        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{server}/ws"))
            .await
            .unwrap();
        let sse = reqwest::get(format!("http://{server}/poll?sid=mute&ack=0"))
            .await
            .unwrap();
        assert!(sse.status().is_success());
        let mut sse = sse.bytes_stream();

        loop {
            match timeout(BOUND, ws.next()).await {
                Err(_) => panic!("ws peer that never handshakes is still connected"),
                Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_))))
                | Ok(Some(Err(_)))
                | Ok(None) => break,
                Ok(Some(Ok(_))) => continue,
            }
        }
        loop {
            match timeout(BOUND, sse.next()).await {
                Err(_) => panic!("sse peer that never handshakes is still attached"),
                Ok(Some(Ok(_))) => continue,
                Ok(Some(Err(_))) | Ok(None) => break,
            }
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn client_gives_up_on_a_server_that_never_answers_the_handshake() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("mute-server");
        let router = ws_router(&Config::DEFAULT, |t: WsServerTransport| async move {
            let _held = t;
            std::future::pending::<()>().await;
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });

        let mut cfg = fx.client_cfg(vec![], &[]);
        cfg.tuning.session.handshake_timeout_ms = 1_000;
        let t = WsClientTransport::connect(&format!("http://{addr}"), &Config::DEFAULT)
            .await
            .unwrap();
        let res = timeout(
            BOUND,
            session::establish(Box::new(t), &cfg, Role::Initiator),
        )
        .await
        .expect("client handshake against a mute server never gave up");
        assert!(res.is_err());
    })
    .await
    .expect("test timed out");
}

// ---------------------------------------------------------------------------
// 6. The egress proxy's silence cutoff and a resetting route
// ---------------------------------------------------------------------------

/// The egress proxy's ~10 s silence cutoff, scaled down.
const CUTOFF: Duration = Duration::from_millis(1_500);
/// Below the cutoff in the production ratio (4 s against 10 s).
const KEEPALIVE_UNDER: u64 = 600;
const KEEPALIVE_OVER: u64 = 2_000;

/// Every keepalive on both sides at `interval_ms`, as a config file sets it.
fn keepalives_every(interval_ms: u64) -> Config {
    let cfg = Config::parse(&format!(
        "[mux]\n\
         keepalive_interval_ms = {interval_ms}\n\
         dead_peer_timeout_ms = {}\n\
         [transport.ws]\n\
         ping_interval_ms = {interval_ms}\n\
         [transport.sse]\n\
         keepalive_interval_ms = {interval_ms}\n",
        interval_ms * 5 / 2
    ))
    .unwrap();
    cfg.validate().unwrap();
    cfg
}

/// A tunnel through a [`FaultProxy`] killing connections silent for
/// [`CUTOFF`], with one forwarded connection that has echoed once.
struct SilencedLink {
    _fx: Fixture,
    proxy: FaultProxy,
    events: tokio::sync::broadcast::Receiver<Event>,
    client: JoinHandle<anyhow::Result<()>>,
    sock: UnixStream,
    echo_ended: mpsc::UnboundedReceiver<()>,
}

async fn silenced_link(kind: Kind, name: &str, keepalive_ms: u64) -> SilencedLink {
    let fx = Fixture::new(name);
    let echo = fx.path("echo.sock");
    let local = fx.path("local.sock");
    let echo_ended = echo_server(&echo);

    let mut server_cfg = fx.server_cfg(vec![], &[&echo]);
    server_cfg.tuning = keepalives_every(keepalive_ms);
    let server = spawn_server(server_cfg).await;
    let proxy = FaultProxy::start(server).await.unwrap();
    proxy.set_silence_cutoff(Some(CUTOFF));
    let events = proxy.events();
    let mut client_cfg = fx.client_cfg(vec![unix_forward(&local, &echo)], &[]);
    client_cfg.tuning = keepalives_every(keepalive_ms);
    let client = spawn_client(proxy.url(), kind, client_cfg);

    let mut sock = connect_unix(&local).await;
    assert_echo(&mut sock, b"before idling").await;
    SilencedLink {
        _fx: fx,
        proxy,
        events,
        client,
        sock,
        echo_ended,
    }
}

/// The next connection the proxy closes, if one closes within `within`.
async fn next_close(
    events: &mut tokio::sync::broadcast::Receiver<Event>,
    within: Duration,
) -> Option<CloseReason> {
    use tokio::sync::broadcast::error::RecvError;
    timeout(within, async {
        loop {
            match events.recv().await {
                Ok(Event::Closed(_, reason)) => return reason,
                Ok(Event::Opened(_)) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => std::future::pending().await,
            }
        }
    })
    .await
    .ok()
}

#[tokio::test]
async fn ws_keepalives_hold_an_idle_link_open_through_the_silence_cutoff() {
    timeout(TEST_TIMEOUT, async {
        let mut link = silenced_link(Kind::Ws, "silence-ws", KEEPALIVE_UNDER).await;
        let closed = next_close(&mut link.events, CUTOFF * 4).await;
        assert_eq!(closed, None, "the proxy closed the idle link");
        assert_echo(&mut link.sock, b"after idling past the cutoff").await;
        assert!(!link.client.is_finished(), "client session ended");
        assert_eq!(link.proxy.stats().silence, 0);
        link.client.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn ws_keepalive_above_the_silence_cutoff_loses_the_link() {
    timeout(TEST_TIMEOUT, async {
        let mut link = silenced_link(Kind::Ws, "silence-ws-over", KEEPALIVE_OVER).await;
        let closed = next_close(&mut link.events, CUTOFF + BOUND).await;
        assert_eq!(closed, Some(CloseReason::Silence));
        assert_closed(&mut link.sock, BOUND).await;
        assert_ended(&mut link.echo_ended, BOUND, "server-side forwarded socket").await;
        assert!(
            timeout(BOUND, link.client).await.is_ok(),
            "client session outlived its link"
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn sse_keepalives_hold_an_idle_link_open_through_the_silence_cutoff() {
    timeout(TEST_TIMEOUT, async {
        let mut link = silenced_link(Kind::Sse, "silence-sse", KEEPALIVE_UNDER).await;
        let closed = next_close(&mut link.events, CUTOFF * 4).await;
        assert_eq!(
            closed, None,
            "the proxy closed a connection of the idle link"
        );
        assert_echo(&mut link.sock, b"after idling past the cutoff").await;
        assert!(!link.client.is_finished(), "client session ended");
        link.client.abort();
    })
    .await
    .expect("test timed out");
}

/// Unlike ws, an SSE session outlives its HTTP connections: the client
/// re-polls and resumes after each silence kill.
#[tokio::test]
async fn sse_session_resumes_across_silence_kills() {
    timeout(TEST_TIMEOUT, async {
        let mut link = silenced_link(Kind::Sse, "silence-sse-over", KEEPALIVE_OVER).await;
        let closed = next_close(&mut link.events, CUTOFF + BOUND).await;
        assert_eq!(closed, Some(CloseReason::Silence));
        let closed = next_close(&mut link.events, CUTOFF + BOUND).await;
        assert_eq!(closed, Some(CloseReason::Silence));
        assert_echo(&mut link.sock, b"after the silence kills").await;
        assert!(!link.client.is_finished(), "client session ended");
        link.client.abort();
    })
    .await
    .expect("test timed out");
}

/// Forwards both ways (one listener per side), two connections on each.
struct BusyLink {
    _fx: Fixture,
    proxy: FaultProxy,
    client: JoinHandle<anyhow::Result<()>>,
    socks: Vec<UnixStream>,
    echo_ended: mpsc::UnboundedReceiver<()>,
}

async fn busy_link(kind: Kind, name: &str) -> BusyLink {
    let fx = Fixture::new(name);
    let echo = fx.path("echo.sock");
    let client_side = fx.path("client-side.sock");
    let server_side = fx.path("server-side.sock");
    let echo_ended = echo_server(&echo);

    let server =
        spawn_server(fx.server_cfg(vec![unix_forward(&server_side, &echo)], &[&echo])).await;
    let proxy = FaultProxy::start(server).await.unwrap();
    let client = spawn_client(
        proxy.url(),
        kind,
        fx.client_cfg(vec![unix_forward(&client_side, &echo)], &[&echo]),
    );

    let mut socks = Vec::new();
    for listener in [&client_side, &server_side, &client_side, &server_side] {
        let mut sock = connect_unix(listener).await;
        assert_echo(&mut sock, b"before the reset").await;
        socks.push(sock);
    }
    BusyLink {
        _fx: fx,
        proxy,
        client,
        socks,
        echo_ended,
    }
}

/// A ws session dies with its connection: a reset closes every forwarded
/// socket on both sides at once, long before the dead-peer timeout could.
#[tokio::test]
async fn ws_reset_closes_every_forwarded_socket_at_once() {
    timeout(TEST_TIMEOUT, async {
        let mut link = busy_link(Kind::Ws, "reset-ws").await;
        let at_once = ms(MuxConfig::DEFAULT.dead_peer_timeout_ms) / 6;

        link.proxy.reset();
        for sock in &mut link.socks {
            assert_closed(sock, at_once).await;
        }
        for _ in 0..link.socks.len() {
            assert_ended(&mut link.echo_ended, at_once, "peer-side forwarded socket").await;
        }
        assert!(
            timeout(BOUND, link.client).await.is_ok(),
            "client session outlived a reset link"
        );
        assert!(link.proxy.stats().reset >= 1);
    })
    .await
    .expect("test timed out");
}

/// An SSE session resumes over fresh connections after a reset, so every
/// forwarded socket survives it.
#[tokio::test]
async fn sse_session_survives_a_reset() {
    timeout(TEST_TIMEOUT, async {
        let mut link = busy_link(Kind::Sse, "reset-sse").await;

        link.proxy.reset();
        for sock in &mut link.socks {
            assert_echo(sock, b"after the reset").await;
        }
        assert!(!link.client.is_finished(), "client session ended");
        assert!(link.proxy.stats().reset >= 1);
        link.client.abort();
    })
    .await
    .expect("test timed out");
}
