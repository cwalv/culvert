//! A graceful stop: on SIGTERM a side refuses new local connections and
//! removes its socket files, lets open ones finish, flushes what it queued,
//! and tells the peer it is shutting down, so both ends record why.

use std::process::Stdio;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::time::{timeout, Instant};

use culvert::cli::TransportKind;
use culvert::config::{Config, MuxConfig};
use culvert::connect;
use culvert::events::{Cause, Event, Kind as Ev};
use culvert::faultproxy::FaultProxy;
use culvert::mux::{Mux, Peer};
use culvert::secure::SecureChannel;
use culvert::session::SessionConfig;
use culvert::transport::http::{transport_router, HttpClientTransport, ServerTransport};
use culvert::transport::ws::{ws_router, WsClientTransport, WsServerTransport};
use culvert::transport::Transport;

mod stack;
use stack::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(40);
const FAST: MuxConfig = MuxConfig {
    keepalive_interval_ms: 200,
    dead_peer_timeout_ms: 1_000,
    ..MuxConfig::DEFAULT
};

fn tuning() -> Config {
    let mut cfg = Config {
        mux: FAST,
        ..Config::default()
    };
    cfg.reconnect.backoff_initial_ms = 50;
    cfg.reconnect.backoff_max_ms = 200;
    cfg
}

async fn next(rx: &mut UnboundedReceiver<Event>, kind: Ev) -> Event {
    timeout(BOUND, async {
        loop {
            let e = rx.recv().await.expect("the events sink is gone");
            if e.event == kind {
                return e;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {kind:?} within {BOUND:?}"))
}

fn transport(kind: Kind) -> TransportKind {
    match kind {
        Kind::Ws => TransportKind::Ws,
        _ => TransportKind::Sse,
    }
}

fn dial_loop(
    url: String,
    kind: TransportKind,
    cfg: SessionConfig,
) -> tokio::task::JoinHandle<anyhow::Result<()>> {
    tokio::spawn(async move { connect::dial_loop(&url, kind, &cfg).await })
}

/// A client that shuts down stops its dial loop, removes its forward's
/// socket file, and both ends record `shutdown` as the cause.
async fn client_shuts_down(kind: Kind, name: &str) {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new(name);
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let mut server = fx.server_cfg(vec![], &[&echo]);
        server.tuning = tuning();
        let mut s = server.events.subscribe();
        let addr = spawn_server(server).await;
        let local = fx.path("local.sock");
        let mut client = fx.client_cfg(vec![unix_forward(&local, &echo)], &[]);
        client.tuning = tuning();
        let mut c = client.events.subscribe();
        let shutdown = client.shutdown.clone();
        let task = dial_loop(format!("http://{addr}"), transport(kind), client);

        let mut sock = connect_unix(&local).await;
        assert_echo(&mut sock, b"before").await;
        drop(sock);
        next(&mut s, Ev::StreamClosed).await;

        shutdown.begin();
        let ended = timeout(BOUND, task)
            .await
            .expect("the dial loop went on")
            .unwrap();
        assert!(ended.is_ok(), "{ended:?}");
        let ours = next(&mut c, Ev::SessionDown).await;
        assert_eq!(ours.cause, Some(Cause::Shutdown), "{ours:#?}");
        let theirs = next(&mut s, Ev::SessionDown).await;
        assert_eq!(theirs.cause, Some(Cause::Shutdown), "{theirs:#?}");
        assert_eq!(
            theirs.reason.as_deref(),
            Some("the client is shutting down")
        );
        assert!(!local.exists(), "the forward's socket file is still there");
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn a_client_shutting_down_over_ws_tells_the_server_why() {
    client_shuts_down(Kind::Ws, "down-c-ws").await;
}

#[tokio::test]
async fn a_client_shutting_down_over_sse_tells_the_server_why() {
    client_shuts_down(Kind::Sse, "down-c-sse").await;
}

/// A server that shuts down removes its forward's socket file and tells
/// its client, which records `shutdown` and dials again.
#[tokio::test]
async fn a_server_shutting_down_tells_the_client_why() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("down-s");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let listen = fx.path("listen.sock");
        let mut server = fx.server_cfg(vec![unix_forward(&listen, &echo)], &[]);
        server.tuning = tuning();
        let mut s = server.events.subscribe();
        let shutdown = server.shutdown.clone();
        let addr = spawn_server(server).await;
        let mut client = fx.client_cfg(vec![], &[&echo]);
        client.tuning = tuning();
        let mut c = client.events.subscribe();
        let task = dial_loop(format!("http://{addr}"), TransportKind::Ws, client);

        let mut sock = connect_unix(&listen).await;
        assert_echo(&mut sock, b"before").await;
        drop(sock);
        next(&mut c, Ev::StreamClosed).await;

        shutdown.begin();
        let theirs = next(&mut c, Ev::SessionDown).await;
        assert_eq!(theirs.cause, Some(Cause::Shutdown), "{theirs:#?}");
        assert_eq!(
            theirs.reason.as_deref(),
            Some("the server is shutting down")
        );
        let ours = next(&mut s, Ev::SessionDown).await;
        assert_eq!(ours.cause, Some(Cause::Shutdown), "{ours:#?}");
        assert!(!listen.exists(), "the forward's socket file is still there");
        assert!(!task.is_finished(), "the client stopped dialing");
        task.abort();
    })
    .await
    .expect("test timed out");
}

/// An open forwarded connection keeps working through the drain and the
/// session ends once it closes; a new local one is refused from the start.
#[tokio::test]
async fn open_connections_drain_and_new_local_ones_are_refused() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("down-drain");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let mut server = fx.server_cfg(vec![], &[&echo]);
        server.tuning = tuning();
        let mut s = server.events.subscribe();
        let addr = spawn_server(server).await;
        let local = fx.path("local.sock");
        let mut client = fx.client_cfg(vec![unix_forward(&local, &echo)], &[]);
        client.tuning = tuning();
        client.tuning.session.shutdown_drain_ms = 20_000;
        let shutdown = client.shutdown.clone();
        let task = dial_loop(format!("http://{addr}"), TransportKind::Ws, client);

        let mut held = connect_unix(&local).await;
        assert_echo(&mut held, b"before").await;
        shutdown.begin();
        timeout(BOUND, async {
            while local.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the listener stayed up");
        assert!(tokio::net::UnixStream::connect(&local).await.is_err());
        assert_echo(&mut held, b"while draining").await;
        assert!(!task.is_finished(), "the session ended before its stream");
        let closed_at = Instant::now();
        drop(held);
        let down = next(&mut s, Ev::SessionDown).await;
        assert_eq!(down.cause, Some(Cause::Shutdown), "{down:#?}");
        assert!(closed_at.elapsed() < Duration::from_secs(5));
        timeout(BOUND, task).await.unwrap().unwrap().unwrap();
    })
    .await
    .expect("test timed out");
}

/// A connection held open does not hold the shutdown past
/// `session.shutdown_drain_ms`: it is cut and the session ends.
#[tokio::test]
async fn the_drain_is_bounded() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("drain-bound");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let mut server = fx.server_cfg(vec![], &[&echo]);
        server.tuning = tuning();
        let addr = spawn_server(server).await;
        let local = fx.path("local.sock");
        let mut client = fx.client_cfg(vec![unix_forward(&local, &echo)], &[]);
        client.tuning = tuning();
        client.tuning.session.shutdown_drain_ms = 300;
        let shutdown = client.shutdown.clone();
        let task = dial_loop(format!("http://{addr}"), TransportKind::Ws, client);
        let mut held = connect_unix(&local).await;
        assert_echo(&mut held, b"before").await;
        shutdown.begin();
        timeout(BOUND, task)
            .await
            .expect("an open connection held the shutdown past its drain")
            .unwrap()
            .unwrap();
        assert_closed(&mut held, BOUND).await;
    })
    .await
    .expect("test timed out");
}

/// A peer that stops reading does not hold the shutdown past
/// `session.shutdown_flush_ms`.
#[tokio::test]
async fn the_flush_is_bounded() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("flush-bound");
        let patient = MuxConfig {
            keepalive_interval_ms: 20_000,
            dead_peer_timeout_ms: 60_000,
            ..MuxConfig::DEFAULT
        };
        let mut server = fx.server_cfg(vec![], &[]);
        server.tuning = tuning();
        server.tuning.mux = patient;
        let addr = spawn_server(server).await;
        let proxy = FaultProxy::start(addr).await.unwrap();
        let mut client = fx.client_cfg(vec![], &[]);
        client.tuning = tuning();
        client.tuning.mux = patient;
        client.tuning.session.shutdown_flush_ms = 300;
        let mut c = client.events.subscribe();
        let shutdown = client.shutdown.clone();
        let task = dial_loop(proxy.url(), TransportKind::Ws, client);
        next(&mut c, Ev::SessionUp).await;
        proxy.freeze();
        shutdown.begin();
        timeout(BOUND, task)
            .await
            .expect("a stalled peer held the shutdown past its flush")
            .unwrap()
            .unwrap();
        proxy.thaw();
    })
    .await
    .expect("test timed out");
}

/// A new connection on a server forward, made while the client is draining
/// with another of the forward's connections still open.
struct DrainingPeer {
    fx: Fixture,
    echo: std::path::PathBuf,
    addr: std::net::SocketAddr,
    server_events: UnboundedReceiver<Event>,
    fresh: tokio::net::UnixStream,
    _held: tokio::net::UnixStream,
    _echo: UnboundedReceiver<()>,
    client: tokio::task::JoinHandle<anyhow::Result<()>>,
}

async fn a_connection_toward_a_draining_peer(
    name: &str,
    server_tuning: impl FnOnce(&mut Config),
    client_drain_ms: u64,
) -> DrainingPeer {
    let fx = Fixture::new(name);
    let echo = fx.path("echo.sock");
    let echo_task = echo_server(&echo);
    let listen = fx.path("listen.sock");
    let mut server = fx.server_cfg(vec![unix_forward(&listen, &echo)], &[]);
    server.tuning = tuning();
    server_tuning(&mut server.tuning);
    let mut server_events = server.events.subscribe();
    let addr = spawn_server(server).await;
    let local = fx.path("local.sock");
    let mut client = fx.client_cfg(vec![unix_forward(&local, &echo)], &[&echo]);
    client.tuning = tuning();
    client.tuning.session.shutdown_drain_ms = client_drain_ms;
    let shutdown = client.shutdown.clone();
    let task = dial_loop(format!("http://{addr}"), TransportKind::Ws, client);

    let mut held = connect_unix(&listen).await;
    assert_echo(&mut held, b"before").await;
    next(&mut server_events, Ev::StreamOpen).await;
    shutdown.begin();
    timeout(BOUND, async {
        while local.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the client did not begin its shutdown");
    let mut fresh = connect_unix(&listen).await;
    fresh.write_all(b"in the drain").await.unwrap();
    DrainingPeer {
        fx,
        echo,
        addr,
        server_events,
        fresh,
        _held: held,
        _echo: echo_task,
        client: task,
    }
}

/// The next `stream_closed` on the listening side.
async fn listening_side_closed(rx: &mut UnboundedReceiver<Event>) -> Event {
    timeout(BOUND, async {
        loop {
            let e = rx.recv().await.expect("the events sink is gone");
            if e.event == Ev::StreamClosed && e.listen.is_some() {
                return e;
            }
        }
    })
    .await
    .expect("no stream_closed on the listening side")
}

/// A stream opened toward a side that is draining is refused at once, with
/// cause `shutdown` on both ends' terms; one too big to start over is
/// closed.
#[tokio::test]
async fn a_stream_toward_a_draining_side_is_refused_with_the_cause() {
    timeout(TEST_TIMEOUT, async {
        let mut peer = a_connection_toward_a_draining_peer(
            "drain-refuse",
            |t| t.forward.replay_bytes = 0,
            20_000,
        )
        .await;
        let closed = listening_side_closed(&mut peer.server_events).await;
        assert_eq!(closed.cause, Some(Cause::Shutdown), "{closed:#?}");
        assert_eq!(
            closed.reason.as_deref(),
            Some("the client is shutting down"),
            "{closed:#?}"
        );
        assert_closed(&mut peer.fresh, BOUND).await;
        peer.client.abort();
    })
    .await
    .expect("test timed out");
}

/// A connection the peer refused because it is shutting down starts over on
/// the next session, as do connections made after it, rather than failing
/// for the rest of the drain.
#[tokio::test]
async fn a_connection_made_during_the_peers_drain_goes_to_the_next_session() {
    timeout(TEST_TIMEOUT, async {
        let mut peer = a_connection_toward_a_draining_peer("drain-next", |_| {}, 1_000).await;
        let closed = listening_side_closed(&mut peer.server_events).await;
        assert_eq!(closed.cause, Some(Cause::Shutdown), "{closed:#?}");
        let listen = peer.fx.path("listen.sock");
        let mut later = connect_unix(&listen).await;
        later.write_all(b"after it").await.unwrap();

        let mut next_client = peer.fx.client_cfg(vec![], &[&peer.echo]);
        next_client.tuning = tuning();
        let task = dial_loop(
            format!("http://{}", peer.addr),
            TransportKind::Ws,
            next_client,
        );
        let mut got = [0u8; 12];
        timeout(BOUND, peer.fresh.read_exact(&mut got))
            .await
            .expect("the refused connection was not relayed by the next session")
            .unwrap();
        assert_eq!(&got, b"in the drain");
        let mut got = [0u8; 8];
        timeout(BOUND, later.read_exact(&mut got))
            .await
            .expect("a later connection was not relayed by the next session")
            .unwrap();
        assert_eq!(&got, b"after it");
        let mut refused_again = 0;
        while let Ok(e) = peer.server_events.try_recv() {
            if e.event == Ev::StreamClosed && e.cause == Some(Cause::Shutdown) {
                refused_again += 1;
            }
        }
        assert_eq!(
            refused_again, 0,
            "the draining session took new connections"
        );
        peer.client.abort();
        task.abort();
    })
    .await
    .expect("test timed out");
}

/// What a client had queued when its graceful end returned is on the wire,
/// though its runtime is torn down at once, as a process exits. The link is
/// frozen while the client writes, so its transport's queue holds the bytes
/// when it finishes.
fn finish_then_exit(kind: Kind) {
    // More than loopback's socket buffers take, so some of it is still in
    // the transport's queue when the client finishes.
    const LEN: usize = 16 << 20;
    const WIDE: MuxConfig = MuxConfig {
        receive_window_bytes: 32 << 20,
        ..MuxConfig::DEFAULT
    };
    let fx = Fixture::new(match kind {
        Kind::Ws => "flush-ws",
        _ => "flush-sse",
    });
    let server_rt = tokio::runtime::Runtime::new().unwrap();
    let (got_tx, mut got_rx) = mpsc::unbounded_channel::<usize>();
    let server_key = fx.server.private.clone();
    let client_pub = fx.client.public.clone();
    let proxy = server_rt.block_on(async {
        let handle = move |t: Box<dyn Transport>| {
            let (key, peer, got) = (server_key.clone(), client_pub.clone(), got_tx.clone());
            async move {
                let chan = SecureChannel::responder(t, &key, &peer, &[]).await.unwrap();
                let mux = Mux::start(chan, false, WIDE, Peer::like(&WIDE));
                let (_, mut stream) = mux.accept().await.unwrap();
                let mut total = 0;
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                let _ = got.send(total);
            }
        };
        let cfg = Config::default();
        let ws = handle.clone();
        let router = transport_router(&cfg, move |t: ServerTransport| handle(Box::new(t)))
            .merge(ws_router(&cfg, move |t: WsServerTransport| ws(Box::new(t))));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        FaultProxy::start(addr).await.unwrap()
    });

    let client_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    client_rt.block_on(async {
        let url = proxy.url();
        let mut cfg = Config::default();
        cfg.transport.ws.channel_capacity = 4096;
        cfg.reliable.channel_capacity = 4096;
        cfg.reliable.max_unacked_bytes = 64 << 20;
        let t: Box<dyn Transport> = match kind {
            Kind::Ws => Box::new(WsClientTransport::connect(&url, &cfg).await.unwrap()),
            _ => Box::new(HttpClientTransport::connect(&url, &cfg).await.unwrap()),
        };
        let chan = SecureChannel::initiator(t, &fx.client.private, &fx.server.public, &[])
            .await
            .unwrap();
        let mux = Mux::start(chan, true, WIDE, Peer::like(&WIDE));
        let mut stream = mux.open("bulk").await;
        proxy.freeze();
        stream.write_all(&vec![7u8; LEN]).await.unwrap();
        drop(stream);
        mux.finish(None);
        proxy.thaw();
        timeout(TEST_TIMEOUT, mux.flushed())
            .await
            .expect("finish never flushed");
    });
    drop(client_rt);

    let got = server_rt.block_on(async { timeout(TEST_TIMEOUT, got_rx.recv()).await });
    assert_eq!(got.ok().flatten(), Some(LEN), "the far side missed bytes");
}

#[test]
fn a_finished_ws_client_has_flushed_when_its_process_exits() {
    finish_then_exit(Kind::Ws);
}

#[test]
fn a_finished_sse_client_has_flushed_when_its_process_exits() {
    finish_then_exit(Kind::Sse);
}

/// `fx`'s keys as `--our-key` / `--peer-pub` files.
fn key_args(fx: &Fixture, server: bool) -> Vec<String> {
    let (ours, peer, name) = if server {
        (&fx.server, &fx.client, "s")
    } else {
        (&fx.client, &fx.server, "c")
    };
    let our_key = fx.path(&format!("{name}.key"));
    let peer_pub = fx.path(&format!("{name}-peer.pub"));
    std::fs::write(&our_key, STANDARD.encode(&ours.private)).unwrap();
    std::fs::write(&peer_pub, STANDARD.encode(&peer.public)).unwrap();
    vec![
        "--our-key".into(),
        our_key.display().to_string(),
        "--peer-pub".into(),
        peer_pub.display().to_string(),
    ]
}

fn culvert(args: &[String]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_culvert"));
    cmd.args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

fn sigterm(child: &tokio::process::Child) {
    let pid = child.id().expect("the process already exited") as libc::pid_t;
    // SAFETY: kill has no memory effects; pid is our own child.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
}

/// The JSON event lines a process wrote on stderr.
async fn event_lines(stderr: tokio::process::ChildStderr) -> Vec<Value> {
    let mut lines = BufReader::new(stderr).lines();
    let mut events = Vec::new();
    while let Ok(Some(line)) = lines.next_line().await {
        if let Ok(event) = serde_json::from_str::<Value>(&line) {
            events.push(event);
        }
    }
    events
}

/// `culvert connect` given SIGTERM ends its session with a reason both ends
/// record, removes its forward's socket file and exits 0.
#[tokio::test]
async fn sigterm_ends_connect_gracefully() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("term-c");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let mut server = fx.server_cfg(vec![], &[&echo]);
        server.tuning = tuning();
        let mut s = server.events.subscribe();
        let addr = spawn_server(server).await;
        let local = fx.path("local.sock");
        let mut args = vec![
            "connect".to_string(),
            format!("http://{addr}"),
            "--transport".into(),
            "ws".into(),
            "--forward".into(),
            format!("unix:{} => peer:unix:{}", local.display(), echo.display()),
        ];
        args.extend(key_args(&fx, false));
        let mut child = culvert(&args).spawn().unwrap();
        let stderr = tokio::spawn(event_lines(child.stderr.take().unwrap()));

        let mut sock = connect_unix(&local).await;
        assert_echo(&mut sock, b"through the binary").await;
        drop(sock);
        next(&mut s, Ev::StreamClosed).await;
        sigterm(&child);
        let status = timeout(BOUND, child.wait())
            .await
            .expect("connect did not exit on SIGTERM")
            .unwrap();
        assert_eq!(status.code(), Some(0), "{status:?}");
        assert!(!local.exists(), "the forward's socket file is still there");
        let theirs = next(&mut s, Ev::SessionDown).await;
        assert_eq!(theirs.cause, Some(Cause::Shutdown), "{theirs:#?}");
        let events = stderr.await.unwrap();
        let down = events
            .iter()
            .find(|e| e["event"] == "session_down")
            .expect("connect wrote no session_down");
        assert_eq!(down["cause"], "shutdown", "{down}");
        assert!(
            events.iter().any(|e| e["event"] == "forward_unbound"
                && e["listen"] == format!("unix:{}", local.display())),
            "{events:#?}"
        );
    })
    .await
    .expect("test timed out");
}

/// `culvert serve` given SIGTERM while its forward is relaying to the
/// client lets that connection deliver every byte, tells its client why,
/// removes its forward's socket file and exits 0.
async fn sigterm_ends_serve(kind: Kind, name: &str) {
    const LEN: usize = 4 << 20;
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new(name);
        let source = fx.path("source.sock");
        let sources = tokio::net::UnixListener::bind(&source).unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = sources.accept().await {
                tokio::spawn(async move {
                    let _ = sock.write_all(&vec![9u8; LEN]).await;
                    let _ = sock.shutdown().await;
                    let _ = sock.read_to_end(&mut Vec::new()).await;
                });
            }
        });
        let listen = fx.path("listen.sock");
        let free = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = free.local_addr().unwrap();
        drop(free);
        let mut args = vec![
            "serve".to_string(),
            "--listen".into(),
            addr.to_string(),
            "--base-path".into(),
            "/".into(),
            "--forward".into(),
            format!(
                "unix:{} => peer:unix:{}",
                listen.display(),
                source.display()
            ),
        ];
        args.extend(key_args(&fx, true));
        let mut child = culvert(&args).spawn().unwrap();
        let stderr = tokio::spawn(event_lines(child.stderr.take().unwrap()));

        let mut client = fx.client_cfg(vec![], &[&source]);
        client.tuning = tuning();
        let mut c = client.events.subscribe();
        let task = dial_loop(format!("http://{addr}"), transport(kind), client);
        next(&mut c, Ev::SessionUp).await;
        let mut sock = connect_unix(&listen).await;
        let mut first = [0u8; 1];
        timeout(BOUND, sock.read_exact(&mut first))
            .await
            .expect("nothing came through the forward")
            .unwrap();

        sigterm(&child);
        let mut got = 1;
        timeout(BOUND, async {
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n @ 1..) = sock.read(&mut buf).await {
                got += n;
            }
        })
        .await
        .expect("the forwarded connection was not drained");
        assert_eq!(got, LEN, "the forwarded connection lost bytes");
        drop(sock);
        let theirs = next(&mut c, Ev::SessionDown).await;
        assert_eq!(theirs.cause, Some(Cause::Shutdown), "{theirs:#?}");
        let status = timeout(BOUND, child.wait())
            .await
            .expect("serve did not exit on SIGTERM")
            .unwrap();
        assert_eq!(status.code(), Some(0), "{status:?}");
        assert!(!listen.exists(), "the forward's socket file is still there");
        let events = stderr.await.unwrap();
        let down = events
            .iter()
            .find(|e| e["event"] == "session_down")
            .expect("serve wrote no session_down");
        assert_eq!(down["cause"], "shutdown", "{down}");
        task.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn sigterm_ends_serve_gracefully_over_ws() {
    sigterm_ends_serve(Kind::Ws, "term-s-ws").await;
}

#[tokio::test]
async fn sigterm_ends_serve_gracefully_over_sse() {
    sigterm_ends_serve(Kind::Sse, "term-s-sse").await;
}
