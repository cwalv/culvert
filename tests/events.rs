//! Lifecycle events: each transition of a session, a forward listener and a
//! forwarded stream emits one event on each side, a session's end with the
//! cause that drove it.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

use culvert::cli::TransportKind;
use culvert::config::{Config, MuxConfig, TelemetryConfig};
use culvert::connect;
use culvert::events::{Cause, Event, Kind, Side};
use culvert::faultproxy::FaultProxy;
use culvert::forward::{DialPolicy, Endpoint, Forward};
use culvert::hello::{Hello, Record, SessionRole, BUILD, PROTOCOL};
use culvert::keys;
use culvert::mux::Refused;
use culvert::secure::SecureChannel;
use culvert::session::{self, Role, SessionConfig};
use culvert::transport::http::HttpClientTransport;
use culvert::transport::ws::WsClientTransport;
use culvert::transport::{mem, Transport, TransportSink, TransportSource};

mod stack;
use stack::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(40);
const FAST: MuxConfig = MuxConfig {
    keepalive_interval_ms: 200,
    dead_peer_timeout_ms: 1_000,
    ..MuxConfig::DEFAULT
};

fn fast() -> Config {
    let mut cfg = Config {
        mux: FAST,
        ..Config::default()
    };
    cfg.reconnect.backoff_initial_ms = 50;
    cfg.reconnect.backoff_max_ms = 200;
    cfg
}

/// The next event `side` emits of `kind`, skipping others.
async fn next(rx: &mut UnboundedReceiver<Event>, kind: Kind) -> Event {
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

/// Every event up to and including the first that `last` matches.
async fn until(rx: &mut UnboundedReceiver<Event>, last: impl Fn(&Event) -> bool) -> Vec<Event> {
    let mut seen = Vec::new();
    timeout(BOUND, async {
        loop {
            let e = rx.recv().await.expect("the events sink is gone");
            let done = last(&e);
            seen.push(e);
            if done {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no matching event within {BOUND:?}: {seen:#?}"));
    seen
}

/// The next `session_down`, which must carry `cause`.
async fn down(rx: &mut UnboundedReceiver<Event>, cause: Cause) -> Event {
    let e = next(rx, Kind::SessionDown).await;
    assert_eq!(e.cause, Some(cause), "{e:#?}");
    e
}

fn server_cfg(fx: &Fixture, allow: &[&Path]) -> SessionConfig {
    let mut cfg = fx.server_cfg(vec![], allow);
    cfg.tuning = fast();
    cfg
}

fn client_cfg(fx: &Fixture, listen: &Path, echo: &Path) -> SessionConfig {
    let mut cfg = fx.client_cfg(vec![unix_forward(listen, echo)], &[]);
    cfg.tuning = fast();
    cfg
}

/// Over ws: both ends name the same session and each other's key, the
/// forward is bound for the process, a stream reports what it moved, and a
/// cut link ends the session on both ends as `peer_closed`, failing a
/// stream still open as `tunnel_down`; the forward is unbound only when the
/// client goes.
#[tokio::test]
async fn a_session_reports_every_transition_and_a_cut_link_as_peer_closed() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-life");
        let echo = fx.path("echo.sock");
        let local = fx.path("local.sock");
        let _echo = echo_server(&echo);
        let server = server_cfg(&fx, &[&echo]);
        let mut s = server.events.subscribe();
        let addr = spawn_server(server).await;
        let proxy = FaultProxy::start(addr).await.unwrap();
        let client = client_cfg(&fx, &local, &echo);
        let mut c = client.events.subscribe();
        let instance = client.instance.clone();
        let task = spawn_client(proxy.url(), stack::Kind::Ws, client);

        let c_up = next(&mut c, Kind::SessionUp).await;
        let s_up = next(&mut s, Kind::SessionUp).await;
        assert_eq!(c_up.side, Side::Client);
        assert_eq!(s_up.side, Side::Server);
        let id = c_up.session.clone().expect("no session id");
        assert_eq!(id.len(), 16, "{id}");
        assert_eq!(s_up.session.as_deref(), Some(id.as_str()));
        assert_eq!(c_up.peer_key, Some(keys::fingerprint(&fx.server.public)));
        assert_eq!(s_up.peer_key, Some(keys::fingerprint(&fx.client.public)));
        for e in [&c_up, &s_up] {
            assert_eq!(e.instance.as_deref(), Some(instance.as_str()));
            assert_eq!(e.transport.as_deref(), Some("ws"));
            assert_eq!(e.role, Some(SessionRole::Main));
            assert_eq!(e.peer_build.as_deref(), Some(BUILD));
            assert_eq!(e.peer_protocol, Some(PROTOCOL));
            assert_eq!(e.cause, None);
        }
        assert_eq!(c_up.peer_addr, Some(proxy.url()));
        let from = s_up.peer_addr.clone().expect("no peer address");
        assert!(from.starts_with("127.0.0.1:"), "{from}");

        let bound = next(&mut c, Kind::ForwardBound).await;
        let listen = format!("unix:{}", local.display());
        let target = format!("unix:{}", echo.display());
        assert_eq!(bound.listen.as_deref(), Some(listen.as_str()));
        assert_eq!(bound.forward.as_deref(), Some(target.as_str()));
        assert_eq!(bound.session, None);

        let mut sock = connect_unix(&local).await;
        assert_echo(&mut sock, b"12345").await;
        let c_open = next(&mut c, Kind::StreamOpen).await;
        let s_open = next(&mut s, Kind::StreamOpen).await;
        assert_eq!(c_open.listen.as_deref(), Some(listen.as_str()));
        assert_eq!(s_open.listen, None);
        assert_eq!(s_open.forward.as_deref(), Some(target.as_str()));
        assert_eq!(s_open.stream, c_open.stream);
        sock.shutdown().await.unwrap();
        drop(sock);
        for rx in [&mut c, &mut s] {
            let closed = next(rx, Kind::StreamClosed).await;
            assert_eq!(closed.cause, None, "{closed:#?}");
            assert_eq!(closed.stream, c_open.stream);
            assert_eq!((closed.bytes_out, closed.bytes_in), (Some(5), Some(5)));
        }

        let mut held = connect_unix(&local).await;
        assert_echo(&mut held, b"held").await;
        let held_id = next(&mut c, Kind::StreamOpen).await.stream;
        proxy.cut();
        let closed = next(&mut c, Kind::StreamClosed).await;
        assert_eq!(closed.stream, held_id);
        assert_eq!(closed.cause, Some(Cause::TunnelDown), "{closed:#?}");
        assert_eq!((closed.bytes_out, closed.bytes_in), (Some(4), Some(4)));
        let c_down = down(&mut c, Cause::PeerClosed).await;
        let s_down = down(&mut s, Cause::PeerClosed).await;
        for e in [&c_down, &s_down] {
            assert_eq!(e.session.as_deref(), Some(id.as_str()));
            assert!(e.bytes_out >= Some(9) && e.bytes_in >= Some(9), "{e:#?}");
            assert!(e.duration_ms.is_some());
        }
        assert!(task.await.unwrap().is_err());
        let unbound = next(&mut c, Kind::ForwardUnbound).await;
        assert_eq!(unbound.listen.as_deref(), Some(listen.as_str()));
        assert!(!local.exists(), "the listener's path outlived the client");
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn a_frozen_link_ends_as_ping_timeout_on_both_ends() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-frozen");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let server = server_cfg(&fx, &[&echo]);
        let mut s = server.events.subscribe();
        let proxy = FaultProxy::start(spawn_server(server).await).await.unwrap();
        let client = client_cfg(&fx, &fx.path("local.sock"), &echo);
        let mut c = client.events.subscribe();
        let task = spawn_client(proxy.url(), stack::Kind::Ws, client);
        next(&mut c, Kind::SessionUp).await;
        next(&mut s, Kind::SessionUp).await;
        proxy.freeze();
        down(&mut c, Cause::PingTimeout).await;
        down(&mut s, Cause::PingTimeout).await;
        task.abort();
    })
    .await
    .expect("test timed out");
}

/// A second main client is refused, one asking to take over ends the
/// incumbent as `taken_over`, and a reconnect of the same client ends its
/// lost session as `superseded`: each on both ends.
#[tokio::test]
async fn admission_ends_report_refused_taken_over_and_superseded() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-admit");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let slow = MuxConfig {
            keepalive_interval_ms: 1_000,
            dead_peer_timeout_ms: 8_000,
            ..MuxConfig::DEFAULT
        };
        let mut server = server_cfg(&fx, &[&echo]);
        server.tuning.mux = slow;
        let mut s = server.events.subscribe();
        let addr = spawn_server(server).await;
        let url = format!("http://{addr}");
        let ws = |cfg: SessionConfig| {
            let url = url.clone();
            async move {
                let t = WsClientTransport::connect(&url, &cfg.tuning).await.unwrap();
                session::establish(Box::new(t), &cfg, Role::Initiator).await
            }
        };

        let mut a = client_cfg(&fx, &fx.path("a.sock"), &echo);
        a.tuning.mux = slow;
        let mut a_rx = a.events.subscribe();
        let a_session = ws(a.clone()).await.expect("the first client was refused");
        let a_id = next(&mut s, Kind::SessionUp).await.session;

        let mut b = client_cfg(&fx, &fx.path("b.sock"), &echo);
        b.tuning.mux = slow;
        let mut b_rx = b.events.subscribe();
        assert!(ws(b.clone()).await.is_err());
        let is_down = |e: &Event| e.event == Kind::SessionDown;
        let on_b = until(&mut b_rx, is_down).await;
        let refused = on_b.last().unwrap().clone();
        assert_eq!(refused.cause, Some(Cause::Refused), "{refused:#?}");
        assert!(refused.reason.clone().unwrap().contains("use --take-over"));
        let on_s = until(&mut s, is_down).await;
        let s_refused = on_s.last().unwrap();
        assert_eq!(s_refused.cause, Some(Cause::Refused), "{s_refused:#?}");
        assert_eq!(s_refused.session, refused.session);
        for e in on_b.iter().chain(&on_s) {
            assert!(
                !(e.event == Kind::SessionUp && e.session == refused.session),
                "a refused session reported up: {e:#?}"
            );
        }

        let a_run = tokio::spawn({
            let a = a.clone();
            async move { session::run(a_session, &a, SessionRole::Main, std::future::pending()).await }
        });
        b.tuning.session.take_over = true;
        let b_session = ws(b.clone()).await.expect("the take-over was refused");
        let taken = down(&mut s, Cause::TakenOver).await;
        assert_eq!(taken.session, a_id);
        let a_down = down(&mut a_rx, Cause::TakenOver).await;
        assert_eq!(a_down.session, a_id);
        assert!(a_run.await.unwrap().is_err());
        drop(b_session);
        down(&mut b_rx, Cause::Stopped).await;

        let proxy = FaultProxy::start(addr).await.unwrap();
        let mut c = client_cfg(&fx, &fx.path("c.sock"), &echo);
        c.tuning.mux = slow;
        let mut c_rx = c.events.subscribe();
        let t = WsClientTransport::connect(&proxy.url(), &c.tuning).await.unwrap();
        let lost = session::establish(Box::new(t), &c, Role::Initiator)
            .await
            .expect("the client after the take-over was refused");
        let lost_id = next(&mut c_rx, Kind::SessionUp).await.session;
        let lost_run = tokio::spawn({
            let c = c.clone();
            async move { session::run(lost, &c, SessionRole::Main, std::future::pending()).await }
        });
        proxy.freeze();
        let _again = ws(c.clone()).await.expect("the same client was not let back in");
        let superseded = loop {
            let e = next(&mut s, Kind::SessionDown).await;
            if e.session == lost_id {
                break e;
            }
        };
        assert_eq!(superseded.cause, Some(Cause::Superseded), "{superseded:#?}");
        assert!(superseded.reason.unwrap().contains("same client"));
        lost_run.abort();
    })
    .await
    .expect("test timed out");
}

/// An sse client whose server no longer holds its session (it restarted)
/// ends that session as `session_gone`.
#[tokio::test]
async fn an_sse_session_the_server_lost_ends_as_session_gone() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-gone");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let first = spawn_server(server_cfg(&fx, &[&echo])).await;
        let restarted = spawn_server(server_cfg(&fx, &[&echo])).await;
        let proxy = FaultProxy::start(first).await.unwrap();
        let client = client_cfg(&fx, &fx.path("local.sock"), &echo);
        let mut c = client.events.subscribe();
        let task = spawn_client(proxy.url(), stack::Kind::Sse, client);
        let up = next(&mut c, Kind::SessionUp).await;
        assert_eq!(up.transport.as_deref(), Some("sse"));
        proxy.retarget(restarted);
        proxy.cut();
        let gone = down(&mut c, Cause::SessionGone).await;
        assert_eq!(gone.session, up.session);
        task.abort();
    })
    .await
    .expect("test timed out");
}

/// A peer that never finishes the handshake is dropped as
/// `handshake_timeout`, on the server and on the client.
#[tokio::test]
async fn a_mute_peer_ends_as_handshake_timeout_on_either_end() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-mute");
        let mut server = server_cfg(&fx, &[]);
        server.tuning.session.handshake_timeout_ms = 300;
        let mut s = server.events.subscribe();
        let addr = spawn_server(server).await;
        let _mute = WsClientTransport::connect(&format!("http://{addr}"), &Config::default())
            .await
            .unwrap();
        let e = down(&mut s, Cause::HandshakeTimeout).await;
        assert_eq!(e.transport.as_deref(), Some("ws"));
        assert!(e.peer_addr.is_some() && e.session.is_none(), "{e:#?}");

        let mut client = fx.client_cfg(vec![], &[]);
        client.tuning.session.handshake_timeout_ms = 300;
        let mut c = client.events.subscribe();
        let (a, _b) = mem::duplex();
        assert!(session::establish(Box::new(a), &client, Role::Initiator)
            .await
            .is_err());
        let e = down(&mut c, Cause::HandshakeTimeout).await;
        assert_eq!(e.transport.as_deref(), Some("mem"));
    })
    .await
    .expect("test timed out");
}

/// What [`Tamper`] does to every message it reads once armed.
#[derive(Clone, Copy)]
enum Fault {
    Corrupt,
    Fail,
}

/// Passes messages through until armed, then applies its fault to every
/// one it reads.
struct Tamper {
    inner: Box<dyn Transport>,
    armed: Arc<AtomicBool>,
    fault: Fault,
}

struct TamperSource {
    inner: Box<dyn TransportSource>,
    armed: Arc<AtomicBool>,
    fault: Fault,
}

#[async_trait]
impl Transport for Tamper {
    async fn send(&mut self, msg: Vec<u8>) -> anyhow::Result<()> {
        self.inner.send(msg).await
    }
    async fn recv(&mut self) -> anyhow::Result<Option<Vec<u8>>> {
        self.inner.recv().await
    }
    fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>) {
        let (sink, inner) = self.inner.split();
        let (armed, fault) = (self.armed, self.fault);
        (
            sink,
            Box::new(TamperSource {
                inner,
                armed,
                fault,
            }),
        )
    }
    fn name(&self) -> &'static str {
        "mem"
    }
}

#[async_trait]
impl TransportSource for TamperSource {
    async fn recv(&mut self) -> anyhow::Result<Option<Vec<u8>>> {
        let mut msg = self.inner.recv().await?;
        if self.armed.load(Ordering::Relaxed) {
            match self.fault {
                Fault::Corrupt => {
                    if let Some(bytes) = msg.as_mut() {
                        bytes[0] ^= 0xff;
                    }
                }
                Fault::Fail => anyhow::bail!("the link broke"),
            }
        }
        Ok(msg)
    }
}

/// The client's session over a mem link that `fault`s once armed, run
/// until it ends: returns its `session_down`.
async fn a_faulty_link(fx: &Fixture, fault: Fault) -> Event {
    let mut client = fx.client_cfg(vec![], &[]);
    client.tuning = fast();
    let mut server = fx.server_cfg(vec![], &[]);
    server.tuning = fast();
    let mut c = client.events.subscribe();
    let (a, b) = mem::duplex();
    let armed = Arc::new(AtomicBool::new(false));
    let tamper = Tamper {
        inner: Box::new(a),
        armed: armed.clone(),
        fault,
    };
    let (ours, theirs) = tokio::join!(
        session::establish(Box::new(tamper), &client, Role::Initiator),
        session::establish(Box::new(b), &server, Role::Responder),
    );
    let (ours, _theirs) = (ours.unwrap(), theirs.unwrap());
    armed.store(true, Ordering::Relaxed);
    let run = tokio::spawn(async move {
        session::run(ours, &client, SessionRole::Main, std::future::pending()).await
    });
    let e = next(&mut c, Kind::SessionDown).await;
    assert!(run.await.unwrap().is_err());
    e
}

#[tokio::test]
async fn a_message_that_fails_to_decrypt_ends_the_session_as_decrypt_error() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-decrypt");
        let e = a_faulty_link(&fx, Fault::Corrupt).await;
        assert_eq!(e.cause, Some(Cause::DecryptError), "{e:#?}");
        assert!(e.reason.unwrap().contains("decrypt"));
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn a_link_that_fails_to_receive_ends_the_session_as_transport_error() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-transport");
        let e = a_faulty_link(&fx, Fault::Fail).await;
        assert_eq!(e.cause, Some(Cause::TransportError), "{e:#?}");
        assert!(e.reason.unwrap().contains("the link broke"));
    })
    .await
    .expect("test timed out");
}

/// A client holding a wrong server key fails the handshake, and both ends
/// say so as `handshake_failed`.
#[tokio::test]
async fn a_wrong_server_key_ends_as_handshake_failed_on_both_ends() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-wrongkey");
        let mut client = fx.client_cfg(vec![], &[]);
        client.peer_pub = keys::generate().unwrap().public;
        let server = fx.server_cfg(vec![], &[]);
        let (mut c, mut s) = (client.events.subscribe(), server.events.subscribe());
        let (a, b) = mem::duplex();
        let (ours, theirs) = tokio::join!(
            session::establish(Box::new(a), &client, Role::Initiator),
            session::open(Box::new(b), &server, Role::Responder),
        );
        assert!(ours.is_err() && theirs.is_err());
        down(&mut c, Cause::HandshakeFailed).await;
        down(&mut s, Cause::HandshakeFailed).await;
    })
    .await
    .expect("test timed out");
}

/// A client that pinned a key other than the server's is told, over each
/// transport, which keys to check: its end names the key it pinned and its
/// own, and points at `--peer-pub`, whether the server hangs up or never
/// answers.
async fn a_wrong_server_key_is_explained_to_the_client(kind: TransportKind, name: &str) {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new(name);
        let addr = spawn_server(server_cfg(&fx, &[])).await;
        let mut client = fx.client_cfg(vec![], &[]);
        client.tuning = fast();
        client.tuning.session.handshake_timeout_ms = 1_000;
        client.peer_pub = keys::generate().unwrap().public;
        let pinned = keys::encode(&client.peer_pub);
        let mut c = client.events.subscribe();
        let url = format!("http://{addr}");
        let task = tokio::spawn(async move { connect::dial_loop(&url, kind, &client).await });
        let e = next(&mut c, Kind::SessionDown).await;
        let reason = e.reason.unwrap_or_default();
        assert!(reason.contains(&pinned), "{reason}");
        assert!(
            reason.contains(&keys::encode(&fx.client.public)),
            "{reason}"
        );
        assert!(reason.contains("--peer-pub"), "{reason}");
        task.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn a_wrong_server_key_is_explained_to_a_ws_client() {
    a_wrong_server_key_is_explained_to_the_client(TransportKind::Ws, "ev-hint-ws").await;
}

#[tokio::test]
async fn a_wrong_server_key_is_explained_to_an_sse_client() {
    a_wrong_server_key_is_explained_to_the_client(TransportKind::Sse, "ev-hint-sse").await;
}

/// A client whose key the server does not pin is hung up on after handshake
/// message 3: over either transport it ends as `peer_closed`, says the
/// server closed it during the handshake and names its own key to check.
async fn an_unpinned_client_is_told_which_key_to_check(kind: TransportKind, name: &str) {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new(name);
        let mut server = server_cfg(&fx, &[]);
        server.peer_pub = keys::generate().unwrap().public;
        let addr = spawn_server(server).await;
        let mut client = fx.client_cfg(vec![], &[]);
        client.tuning = fast();
        let mut c = client.events.subscribe();
        let url = format!("http://{addr}");
        let task = tokio::spawn(async move { connect::dial_loop(&url, kind, &client).await });
        let e = down(&mut c, Cause::PeerClosed).await;
        let reason = e.reason.unwrap_or_default();
        assert!(reason.contains("during the handshake"), "{reason}");
        assert!(
            reason.contains(&keys::encode(&fx.client.public)),
            "{reason}"
        );
        assert!(reason.contains("--our-key"), "{reason}");
        assert!(reason.contains("--peer-pub"), "{reason}");
        task.abort();
    })
    .await
    .expect("test timed out");
}

/// A server, or a hop, that streams a `/poll` with no event separator ends
/// the sse client's attempt as `transport_error` before the handshake.
#[tokio::test]
async fn an_endless_sse_event_ends_as_transport_error() {
    timeout(TEST_TIMEOUT, async {
        let router = axum::Router::new().route(
            "/poll",
            axum::routing::get(|| async {
                let endless = futures::stream::repeat_with(|| {
                    Ok::<_, std::convert::Infallible>(bytes::Bytes::from_static(&[b'A'; 8192]))
                });
                (
                    [("content-type", "text/event-stream")],
                    axum::body::Body::from_stream(endless),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let fx = Fixture::new("ev-endless");
        let client = fx.client_cfg(vec![], &[]);
        let mut c = client.events.subscribe();
        let t = HttpClientTransport::connect(&format!("http://{addr}"), &client.tuning)
            .await
            .unwrap();
        assert!(session::establish(Box::new(t), &client, Role::Initiator)
            .await
            .is_err());
        let e = down(&mut c, Cause::TransportError).await;
        assert!(e.reason.unwrap_or_default().contains("sse event"));
        server.abort();
    })
    .await
    .expect("test timed out");
}

/// A link that fails while the client waits for the verdict ends as that
/// failure, not as a hang-up: its reason does not send anyone to the keys.
#[tokio::test]
async fn a_link_failing_before_the_verdict_is_not_blamed_on_keys() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-preverdict");
        let client = fx.client_cfg(vec![], &[]);
        let server = fx.server_cfg(vec![], &[]);
        let mut c = client.events.subscribe();
        let (a, b) = mem::duplex();
        let armed = Arc::new(AtomicBool::new(false));
        let tamper = Tamper {
            inner: Box::new(a),
            armed: armed.clone(),
            fault: Fault::Fail,
        };
        let (authenticated_tx, authenticated) = tokio::sync::oneshot::channel();
        let (speak_tx, speak) = tokio::sync::oneshot::channel::<()>();
        let silent_server = tokio::spawn(async move {
            let hello = Hello::ours("mem", MuxConfig::DEFAULT.receive_window_bytes, None);
            let mut chan = SecureChannel::responder(
                Box::new(b),
                &server.our_key,
                &server.peer_pub,
                &hello.encode(),
            )
            .await
            .expect("responder handshake");
            let _ = authenticated_tx.send(());
            let _ = speak.await;
            let _ = chan.send(b"anything but a verdict").await;
            std::future::pending::<()>().await;
        });
        let client_task = tokio::spawn(async move {
            session::establish(Box::new(tamper), &client, Role::Initiator).await
        });
        authenticated.await.unwrap();
        armed.store(true, Ordering::Relaxed);
        speak_tx.send(()).unwrap();
        let e = down(&mut c, Cause::TransportError).await;
        let reason = e.reason.unwrap_or_default();
        assert!(reason.contains("the link broke"), "{reason}");
        assert!(!reason.contains("--peer-pub"), "{reason}");
        assert!(client_task.await.unwrap().is_err());
        silent_server.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn an_unpinned_ws_client_is_told_which_key_to_check() {
    an_unpinned_client_is_told_which_key_to_check(TransportKind::Ws, "ev-unpin-ws").await;
}

#[tokio::test]
async fn an_unpinned_sse_client_is_told_which_key_to_check() {
    an_unpinned_client_is_told_which_key_to_check(TransportKind::Sse, "ev-unpin-sse").await;
}

/// A client key the server does not pin ends the attempt as
/// `handshake_failed` with the key it presented and the one pinned.
#[tokio::test]
async fn an_unpinned_client_key_is_named_in_the_servers_end() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-unpinned");
        let client = fx.client_cfg(vec![], &[]);
        let mut server = fx.server_cfg(vec![], &[]);
        server.peer_pub = keys::generate().unwrap().public;
        let mut s = server.events.subscribe();
        let (a, b) = mem::duplex();
        let (_, theirs) = tokio::join!(
            session::establish(Box::new(a), &client, Role::Initiator),
            session::open(Box::new(b), &server, Role::Responder),
        );
        assert!(theirs.is_err());
        let e = down(&mut s, Cause::HandshakeFailed).await;
        let reason = e.reason.unwrap();
        assert!(
            reason.contains(&keys::encode(&fx.client.public)),
            "{reason}"
        );
        assert!(reason.contains(&keys::encode(&server.peer_pub)), "{reason}");
        assert!(reason.contains("--peer-pub"), "{reason}");
    })
    .await
    .expect("test timed out");
}

/// A session this side ends ends as `closed`.
#[tokio::test]
async fn a_session_stopped_here_ends_as_closed() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-closed");
        let client = fx.client_cfg(vec![], &[]);
        let server = fx.server_cfg(vec![], &[]);
        let mut c = client.events.subscribe();
        let (a, b) = mem::duplex();
        let (ours, _theirs) = tokio::join!(
            session::establish(Box::new(a), &client, Role::Initiator),
            session::establish(Box::new(b), &server, Role::Responder),
        );
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let run = tokio::spawn(async move {
            let stopped = async {
                let _ = stopped.await;
            };
            session::run(ours.unwrap(), &client, SessionRole::Main, stopped).await
        });
        next(&mut c, Kind::SessionUp).await;
        stop.send(()).unwrap();
        down(&mut c, Cause::Closed).await;
        assert!(run.await.unwrap().is_ok());
    })
    .await
    .expect("test timed out");
}

/// A forwarded connection whose local socket fails mid-relay ends as
/// `io_error`: its peer closed it before the echo came back.
#[tokio::test]
async fn a_local_socket_that_fails_mid_relay_ends_as_io_error() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-io");
        let echo = fx.path("echo.sock");
        let local = fx.path("local.sock");
        let _echo = echo_server(&echo);
        let addr = spawn_server(server_cfg(&fx, &[&echo])).await;
        let client = client_cfg(&fx, &local, &echo);
        let mut c = client.events.subscribe();
        let task = spawn_client(format!("http://{addr}"), stack::Kind::Ws, client);
        let mut sock = connect_unix(&local).await;
        sock.write_all(b"echoed to a closed socket").await.unwrap();
        drop(sock);
        let closed = next(&mut c, Kind::StreamClosed).await;
        assert_eq!(closed.cause, Some(Cause::IoError), "{closed:#?}");
        task.abort();
    })
    .await
    .expect("test timed out");
}

/// Idle forward probes emit no stream events on either end.
#[tokio::test]
async fn idle_probes_emit_no_events() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-probe");
        let echo = fx.path("echo.sock");
        let local = fx.path("local.sock");
        let mut dialed = echo_server(&echo);
        let server = server_cfg(&fx, &[&echo]);
        let mut s = server.events.subscribe();
        let addr = spawn_server(server).await;
        let mut client = client_cfg(&fx, &local, &echo);
        client.tuning.forward.probe.idle_ms = 20;
        client.tuning.forward.probe.interval_ms = 20;
        let mut c = client.events.subscribe();
        let task = spawn_client(format!("http://{addr}"), stack::Kind::Ws, client);
        for _ in 0..2 {
            assert_ended(&mut dialed, BOUND, "a probe's dial").await;
        }
        for rx in [&mut c, &mut s] {
            while let Ok(e) = rx.try_recv() {
                assert!(
                    !matches!(e.event, Kind::StreamOpen | Kind::StreamClosed),
                    "a probe emitted {e:#?}"
                );
            }
        }
        task.abort();
    })
    .await
    .expect("test timed out");
}

/// Dropping a running session takes its tunnel down even while a forwarded
/// connection is open: the server sees the link go, and the connection
/// fails as `tunnel_down`.
#[tokio::test]
async fn a_dropped_session_takes_its_open_relays_down() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-dropped");
        let echo = fx.path("echo.sock");
        let local = fx.path("local.sock");
        let _echo = echo_server(&echo);
        let server = server_cfg(&fx, &[&echo]);
        let mut s = server.events.subscribe();
        let addr = spawn_server(server).await;
        let client = client_cfg(&fx, &local, &echo);
        let mut c = client.events.subscribe();
        let task = spawn_client(format!("http://{addr}"), stack::Kind::Ws, client);
        let mut sock = connect_unix(&local).await;
        assert_echo(&mut sock, b"before").await;
        task.abort();
        down(&mut c, Cause::Stopped).await;
        let closed = next(&mut c, Kind::StreamClosed).await;
        assert_eq!(closed.cause, Some(Cause::TunnelDown), "{closed:#?}");
        down(&mut s, Cause::PeerClosed).await;
        assert_closed(&mut sock, BOUND).await;
    })
    .await
    .expect("test timed out");
}

/// The operator's log lines for a session that ends: on the server at INFO
/// for a client that went away, on the client the `tunnel dropped` line
/// older readers match, each with the cause, transport and session.
#[tokio::test]
async fn a_dropped_tunnel_is_logged_on_both_ends_with_its_cause() {
    let logs = Logs::capture();
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-logs");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let server = server_cfg(&fx, &[&echo]);
        let mut s = server.events.subscribe();
        let proxy = FaultProxy::start(spawn_server(server).await).await.unwrap();
        let mut client = client_cfg(&fx, &fx.path("local.sock"), &echo);
        client.tuning.reconnect.enabled = false;
        let mut c = client.events.subscribe();
        let url = proxy.url();
        let dial =
            tokio::spawn(async move { connect::dial_loop(&url, TransportKind::Ws, &client).await });
        let id = next(&mut c, Kind::SessionUp).await.session.unwrap();
        next(&mut s, Kind::SessionUp).await;
        proxy.cut();
        down(&mut s, Cause::PeerClosed).await;
        assert!(dial.await.unwrap().is_err());
        let fields = [
            "cause=peer_closed",
            "transport=\"ws\"",
            &format!("session={id}"),
        ];
        let server_line = timeout(BOUND, async {
            loop {
                let lines = logs.matching(&["session from", "ended: transport closed"]);
                if let Some(line) = lines.into_iter().next() {
                    return line;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("no server line for the session's end");
        assert!(server_line.contains(" INFO "), "{server_line}");
        let client_line = logs
            .matching(&["culvert connect: tunnel dropped"])
            .pop()
            .expect("no client line for the drop");
        for line in [&server_line, &client_line] {
            for field in &fields {
                assert!(line.contains(field), "{field} missing: {line}");
            }
            assert!(line.contains("lived_s="), "{line}");
        }
    })
    .await
    .expect("test timed out");
}

fn another_protocol() -> Vec<u8> {
    Hello {
        liveness: true,
        record: Some(Record {
            protocol: PROTOCOL + 1,
            build: "next".into(),
            transport: "mem".into(),
            window: None,
            admission: false,
            role: None,
            instance: None,
            take_over: false,
            pong: false,
            refusals: false,
        }),
    }
    .encode()
}

/// A peer of another protocol authenticates, then is refused as
/// `protocol_mismatch`, the session named on either end.
#[tokio::test]
async fn a_peer_of_another_protocol_ends_as_protocol_mismatch() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-proto");
        let client = fx.client_cfg(vec![], &[]);
        let mut c = client.events.subscribe();
        let (a, b) = mem::duplex();
        let (ours, theirs) = tokio::join!(
            session::establish(Box::new(a), &client, Role::Initiator),
            async {
                let chan = SecureChannel::responder(
                    Box::new(b),
                    &fx.server.private,
                    &fx.client.public,
                    &another_protocol(),
                )
                .await;
                drop(chan);
            },
        );
        let () = theirs;
        assert!(ours.is_err());
        let e = down(&mut c, Cause::ProtocolMismatch).await;
        assert!(e.session.is_some(), "{e:#?}");

        let server = fx.server_cfg(vec![], &[]);
        let mut s = server.events.subscribe();
        let (a, b) = mem::duplex();
        let hello = another_protocol();
        let (theirs, ours) = tokio::join!(
            SecureChannel::initiator(Box::new(a), &fx.client.private, &fx.server.public, &hello),
            session::open(Box::new(b), &server, Role::Responder),
        );
        assert!(ours.is_err());
        drop(theirs);
        down(&mut s, Cause::ProtocolMismatch).await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn a_server_that_cannot_be_reached_ends_as_setup_failed() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-setup");
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        let mut client = fx.client_cfg(vec![], &[]);
        client.tuning.reconnect.enabled = false;
        let mut c = client.events.subscribe();
        assert!(connect::dial_loop(&url, TransportKind::Ws, &client)
            .await
            .is_err());
        let e = down(&mut c, Cause::SetupFailed).await;
        assert_eq!(e.transport.as_deref(), Some("ws"));
        assert_eq!(e.peer_addr, Some(url));
        assert_eq!(e.instance, Some(client.instance.clone()));
    })
    .await
    .expect("test timed out");
}

/// A stream the accepting side cannot serve ends at once with why, on both
/// sides: an endpoint not allowed, one that cannot be dialed, a spec that
/// does not parse.
#[tokio::test]
async fn streams_the_peer_cannot_dial_report_why() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-dial");
        let missing = fx.path("missing.sock");
        let server = server_cfg(&fx, &[&missing]);
        let mut s = server.events.subscribe();
        let addr = spawn_server(server).await;
        let client = fx.client_cfg(vec![], &[]);
        let t = WsClientTransport::connect(&format!("http://{addr}"), &client.tuning)
            .await
            .unwrap();
        let session = session::establish(Box::new(t), &client, Role::Initiator)
            .await
            .unwrap();
        for (spec, cause) in [
            ("unix:/nonexistent.sock".to_string(), Cause::NotAllowed),
            (format!("unix:{}", missing.display()), Cause::DialFailed),
            ("nonsense".to_string(), Cause::BadSpec),
        ] {
            let mut stream = session.mux.open(spec.clone()).await;
            let open = next(&mut s, Kind::StreamOpen).await;
            let closed = next(&mut s, Kind::StreamClosed).await;
            assert_eq!(closed.stream, open.stream);
            assert_eq!(closed.forward.as_deref(), Some(spec.as_str()));
            assert_eq!(closed.cause, Some(cause), "{closed:#?}");
            let read = timeout(BOUND, stream.read(&mut [0u8; 8]))
                .await
                .expect("the refused stream stayed open")
                .unwrap_err();
            let told = Refused::of(&read).expect("the refusal carries no reason");
            assert!(told.0.starts_with(&format!("{cause}: ")), "{told:?}");
        }
    })
    .await
    .expect("test timed out");
}

/// A loopback TCP address whose accept queue is full, so a dial to it hangs
/// until it times out.
async fn black_hole() -> (tokio::net::TcpListener, Vec<tokio::net::TcpStream>, String) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(0).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut queued = Vec::new();
    loop {
        match timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(s)) => queued.push(s),
            Ok(Err(e)) => panic!("connect {addr}: {e}"),
            Err(_) => return (listener, queued, addr.to_string()),
        }
        assert!(queued.len() < 64, "the accept queue never filled");
    }
}

/// A dial that misses `forward.dial_timeout_ms` reaches the listening side
/// as the stream's cause, and its forward counts it as a dial failure.
#[tokio::test]
async fn a_dial_timeout_reaches_the_listening_side() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-dialto");
        let (_hole, _queued, hole) = black_hole().await;
        let target = Endpoint::Tcp(hole.clone());
        let mut server = server_cfg(&fx, &[]);
        server.policy = Arc::new(DialPolicy::parse(&[target.to_spec()]).unwrap());
        server.tuning.forward.dial_timeout_ms = 300;
        let mut s = server.events.subscribe();
        let addr = spawn_server(server).await;
        let local = fx.path("local.sock");
        let mut client = fx.client_cfg(
            vec![Forward {
                listen: unix(&local),
                dial_on_peer: target.clone(),
            }],
            &[],
        );
        client.tuning = fast();
        let mut c = client.events.subscribe();
        let metrics = client.metrics.clone();
        let task = spawn_client(format!("http://{addr}"), stack::Kind::Ws, client);

        let mut sock = connect_unix(&local).await;
        let closed = next(&mut c, Kind::StreamClosed).await;
        assert_eq!(closed.cause, Some(Cause::DialTimeout), "{closed:#?}");
        let reason = closed.reason.unwrap();
        assert!(
            reason.contains("timed out") && reason.contains(&hole),
            "{reason}"
        );
        let theirs = next(&mut s, Kind::StreamClosed).await;
        assert_eq!(theirs.cause, Some(Cause::DialTimeout), "{theirs:#?}");
        assert_closed(&mut sock, BOUND).await;
        let summary = metrics
            .all()
            .into_iter()
            .find(|(spec, _)| *spec == target.to_spec())
            .expect("no stat for the forward")
            .1;
        assert!(summary.contains("dial_fail=1"), "{summary}");
        task.abort();
    })
    .await
    .expect("test timed out");
}

/// A session whose task is dropped still reports its end, as `stopped`.
#[tokio::test]
async fn a_dropped_session_reports_stopped() {
    let fx = Fixture::new("ev-stopped");
    let client = fx.client_cfg(vec![], &[]);
    let server = fx.server_cfg(vec![], &[]);
    let mut c = client.events.subscribe();
    let (a, b) = mem::duplex();
    let (ours, _theirs) = tokio::join!(
        session::establish(Box::new(a), &client, Role::Initiator),
        session::establish(Box::new(b), &server, Role::Responder),
    );
    let run = tokio::spawn(async move {
        session::run(
            ours.unwrap(),
            &client,
            SessionRole::Main,
            std::future::pending(),
        )
        .await
    });
    next(&mut c, Kind::SessionUp).await;
    run.abort();
    down(&mut c, Cause::Stopped).await;
}

/// An admission server that never gives its verdict ends the client's
/// attempt as `no_verdict`.
#[tokio::test]
async fn a_server_that_gives_no_verdict_ends_as_no_verdict() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-verdict");
        let mut client = fx.client_cfg(vec![], &[]);
        client.tuning.session.handshake_timeout_ms = 300;
        let mut c = client.events.subscribe();
        let (a, b) = mem::duplex();
        let hello = Hello::ours("mem", 1 << 20, None).encode();
        let (ours, theirs) = tokio::join!(
            session::establish(Box::new(a), &client, Role::Initiator),
            SecureChannel::responder(Box::new(b), &fx.server.private, &fx.client.public, &hello),
        );
        assert!(ours.is_err());
        let e = down(&mut c, Cause::NoVerdict).await;
        assert!(e.session.is_some(), "{e:#?}");
        drop(theirs);
    })
    .await
    .expect("test timed out");
}

/// A forward that cannot be bound ends the session as `forward_failed`.
#[tokio::test]
async fn a_forward_that_cannot_bind_ends_as_forward_failed() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-bind");
        let echo = fx.path("echo.sock");
        let addr = spawn_server(server_cfg(&fx, &[&echo])).await;
        let client = client_cfg(&fx, &fx.path("no/such/dir.sock"), &echo);
        let mut c = client.events.subscribe();
        let task = spawn_client(format!("http://{addr}"), stack::Kind::Ws, client);
        let e = down(&mut c, Cause::ForwardFailed).await;
        assert!(e.reason.unwrap().contains("bind"));
        assert!(task.await.unwrap().is_err());
    })
    .await
    .expect("test timed out");
}

/// An sse session whose client vanished, with no resume within
/// `reliable.session_grace_ms`, ends on the server as `session_expired`.
#[tokio::test]
async fn an_unresumed_sse_session_ends_as_session_expired() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-expired");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let mut server = fx.server_cfg(vec![], &[&echo]);
        server.tuning.reliable.session_grace_ms = 300;
        let mut s = server.events.subscribe();
        let addr = spawn_server(server).await;
        let client = fx.client_cfg(vec![], &[]);
        let task = spawn_client(format!("http://{addr}"), stack::Kind::Sse, client);
        let up = next(&mut s, Kind::SessionUp).await;
        task.abort();
        let e = down(&mut s, Cause::SessionExpired).await;
        assert_eq!(e.session, up.session);
    })
    .await
    .expect("test timed out");
}

/// The main session's ping round trip, over a link that adds 20 ms each
/// way, is in the periodic telemetry line and in its `session_down`.
#[tokio::test]
async fn the_ping_round_trip_reaches_the_telemetry_line_and_session_down() {
    let logs = Logs::capture();
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-rtt");
        let echo = fx.path("echo.sock");
        let local = fx.path("local.sock");
        let _echo = echo_server(&echo);
        let proxy = FaultProxy::start(spawn_server(server_cfg(&fx, &[&echo])).await)
            .await
            .unwrap();
        let one_way = Duration::from_millis(20);
        proxy.set_delay(one_way);
        let client = client_cfg(&fx, &local, &echo);
        let mut c = client.events.subscribe();
        let metrics = client.metrics.clone();
        let task = spawn_client(proxy.url(), stack::Kind::Ws, client);
        let mut sock = connect_unix(&local).await;
        assert_echo(&mut sock, b"one stream for a telemetry line").await;
        let telemetry = tokio::spawn(async move {
            let cfg = TelemetryConfig {
                enabled: true,
                interval_ms: 200,
            };
            metrics.log_periodically(&cfg).await
        });

        let line = timeout(BOUND, async {
            loop {
                let timed = logs
                    .matching(&["telemetry:", "rtt_ms="])
                    .into_iter()
                    .find(|l| !l.contains("rtt_ms=none"));
                if let Some(line) = timed {
                    return line;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("no telemetry line with a round trip");
        let rtt: f64 = line
            .split("rtt_ms=")
            .nth(1)
            .and_then(|r| r.split_whitespace().next())
            .and_then(|r| r.parse().ok())
            .unwrap_or_else(|| panic!("{line}"));
        let floor = (one_way * 2).as_millis() as f64;
        assert!(rtt >= floor && rtt < floor * 5.0, "{line}");
        assert!(line.contains("telemetry: opened=1"), "{line}");

        proxy.cut();
        let e = down(&mut c, Cause::PeerClosed).await;
        assert!(e.rtt_ms.is_some_and(|ms| ms >= floor), "{e:#?}");
        telemetry.abort();
        task.abort();
    })
    .await
    .expect("test timed out");
}
