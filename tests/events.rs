//! Lifecycle events: each transition of a session, a forward listener and a
//! forwarded stream emits one event on each side, a session's end with the
//! cause that drove it.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

use culvert::cli::TransportKind;
use culvert::config::{Config, MuxConfig, TelemetryConfig};
use culvert::connect;
use culvert::events::{Cause, Event, Kind, Side};
use culvert::faultproxy::FaultProxy;
use culvert::hello::{Hello, Record, SessionRole, BUILD, PROTOCOL};
use culvert::keys;
use culvert::secure::SecureChannel;
use culvert::session::{self, Role, SessionConfig};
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
/// forward is bound, a stream reports what it moved, and a cut link ends
/// the session on both ends as `peer_closed`, failing a stream still open
/// as `tunnel_down` and unbinding the forward first.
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
        assert_eq!(bound.session.as_deref(), Some(id.as_str()));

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
        let unbound = next(&mut c, Kind::ForwardUnbound).await;
        assert_eq!(unbound.listen.as_deref(), Some(listen.as_str()));
        let c_down = down(&mut c, Cause::PeerClosed).await;
        let s_down = down(&mut s, Cause::PeerClosed).await;
        for e in [&c_down, &s_down] {
            assert_eq!(e.session.as_deref(), Some(id.as_str()));
            assert!(e.bytes_out >= Some(9) && e.bytes_in >= Some(9), "{e:#?}");
            assert!(e.duration_ms.is_some());
        }
        task.abort();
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
        let refused = down(&mut b_rx, Cause::Refused).await;
        assert!(refused.reason.unwrap().contains("use --take-over"));
        let s_refused = down(&mut s, Cause::Refused).await;
        assert_eq!(s_refused.session, refused.session);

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

/// Passes messages through until armed, then corrupts every one it reads.
struct Tamper {
    inner: Box<dyn Transport>,
    armed: Arc<AtomicBool>,
}

struct TamperSource {
    inner: Box<dyn TransportSource>,
    armed: Arc<AtomicBool>,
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
        let armed = self.armed;
        (sink, Box::new(TamperSource { inner, armed }))
    }
    fn name(&self) -> &'static str {
        "mem"
    }
}

#[async_trait]
impl TransportSource for TamperSource {
    async fn recv(&mut self) -> anyhow::Result<Option<Vec<u8>>> {
        let mut msg = self.inner.recv().await?;
        if let Some(bytes) = msg.as_mut().filter(|_| self.armed.load(Ordering::Relaxed)) {
            bytes[0] ^= 0xff;
        }
        Ok(msg)
    }
}

#[tokio::test]
async fn a_message_that_fails_to_decrypt_ends_the_session_as_decrypt_error() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("ev-decrypt");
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
        let e = down(&mut c, Cause::DecryptError).await;
        assert!(e.reason.unwrap().contains("decrypt"));
        assert!(run.await.unwrap().is_err());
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

/// A stream the accepting side cannot serve ends at once with why: an
/// endpoint not allowed, one that cannot be dialed, a spec that does not
/// parse.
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
            let _stream = session.mux.open(spec.clone()).await;
            let open = next(&mut s, Kind::StreamOpen).await;
            let closed = next(&mut s, Kind::StreamClosed).await;
            assert_eq!(closed.stream, open.stream);
            assert_eq!(closed.forward.as_deref(), Some(spec.as_str()));
            assert_eq!(closed.cause, Some(cause), "{closed:#?}");
        }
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
