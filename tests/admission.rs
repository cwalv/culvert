//! One main session per key: a second one is refused unless it takes over, a
//! bumped client backs off, a lost incumbent is replaced, and side sessions
//! coexist with the main one. Clients run `culvert connect`'s own dial loop
//! against a real `serve::router`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};
use tracing::Instrument;

use culvert::cli::TransportKind;
use culvert::config::{ms, Config, MuxConfig};
use culvert::connect;
use culvert::events::{Event, Kind as EventKind};
use culvert::faultproxy::FaultProxy;
use culvert::forward::{Endpoint, Forward};
use culvert::hello::{Hello, Record, SessionRole, PROTOCOL};
use culvert::proto::{Bye, Cause, Frame};
use culvert::secure::SecureChannel;
use culvert::session::{self, Role, SessionConfig};
use culvert::transport::mem;
use culvert::transport::ws::WsClientTransport;

mod stack;
use stack::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(40);
const FAST: MuxConfig = MuxConfig {
    keepalive_interval_ms: 200,
    dead_peer_timeout_ms: 1_000,
    ..MuxConfig::DEFAULT
};
const REFUSAL_LOG_MS: u64 = 1_000;
const BACKOFF_MAX_MS: u64 = 200;

/// Fast liveness and redials, refusals logged every [`REFUSAL_LOG_MS`].
fn tuning() -> Config {
    let mut cfg = Config {
        mux: FAST,
        ..Config::default()
    };
    cfg.reconnect.backoff_initial_ms = 50;
    cfg.reconnect.backoff_max_ms = BACKOFF_MAX_MS;
    cfg.session.refusal_log_interval_ms = REFUSAL_LOG_MS;
    cfg
}

fn server(fx: &Fixture, echo: &Path) -> SessionConfig {
    let mut cfg = fx.server_cfg(vec![], &[echo]);
    cfg.tuning = tuning();
    cfg
}

/// A main client forwarding `listen` to the server's `echo`.
fn client(fx: &Fixture, listen: &Path, echo: &Path) -> SessionConfig {
    let mut cfg = fx.client_cfg(vec![unix_forward(listen, echo)], &[]);
    cfg.tuning = tuning();
    cfg
}

fn kind(kind: Kind) -> TransportKind {
    match kind {
        Kind::Ws => TransportKind::Ws,
        _ => TransportKind::Sse,
    }
}

/// `culvert connect`'s reconnect loop, its log lines tagged `client{id=..}`.
fn dial_loop(
    url: String,
    kind: TransportKind,
    cfg: SessionConfig,
    id: &'static str,
) -> JoinHandle<anyhow::Result<()>> {
    tokio::spawn(
        async move { connect::dial_loop(&url, kind, &cfg).await }
            .instrument(tracing::info_span!("client", id)),
    )
}

fn tag(id: &str) -> String {
    format!("client{{id=\"{id}\"}}")
}

/// A connection through the forward listening at `path`, echoed once.
async fn forwarded(path: &Path) -> UnixStream {
    let mut sock = connect_unix(path).await;
    assert_echo(&mut sock, b"through the forward").await;
    sock
}

/// Which of `paths` gets bound first, within `within`.
async fn first_bound(paths: &[&PathBuf], within: Duration) -> usize {
    let deadline = Instant::now() + within;
    loop {
        if let Some(i) = paths.iter().position(|p| p.exists()) {
            return i;
        }
        assert!(Instant::now() < deadline, "no forward was bound");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn settle_on_the_first(transport: Kind, name: &str) {
    let logs = Logs::capture();
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new(name);
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let server = spawn_server(server(&fx, &echo)).await;
        let paths = [fx.path("a.sock"), fx.path("b.sock")];
        let proxies = [
            FaultProxy::start(server).await.unwrap(),
            FaultProxy::start(server).await.unwrap(),
        ];
        let clients: Vec<_> = ["A", "B"]
            .iter()
            .zip(&paths)
            .zip(&proxies)
            .map(|((id, path), proxy)| {
                dial_loop(proxy.url(), kind(transport), client(&fx, path, &echo), id)
            })
            .collect();

        let first = first_bound(&[&paths[0], &paths[1]], BOUND).await;
        let (winner, loser) = (first, 1 - first);
        let loser_id = ["A", "B"][loser];
        let mut held = forwarded(&paths[winner]).await;
        let watched = Duration::from_millis(3_500);
        let attempts_before = proxies[loser].stats().opened;
        let until = Instant::now() + watched;
        while Instant::now() < until {
            assert!(!paths[loser].exists(), "the second client bound its forward");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_echo(&mut held, b"still the first session").await;
        for c in &clients {
            assert!(!c.is_finished(), "a client's dial loop ended");
        }

        let attempts = proxies[loser].stats().opened - attempts_before;
        let refusals = logs.matching(&[&tag(loser_id), "refused this session"]);
        let max_lines = (watched.as_millis() as u64 / REFUSAL_LOG_MS + 2) as usize;
        assert!(
            (2..=max_lines).contains(&refusals.len()),
            "{} refusal lines while watching: {refusals:#?}",
            refusals.len()
        );
        assert!(
            attempts as usize >= refusals.len() * 3,
            "{attempts} attempts against {} refusal lines: the refusal must not be logged per attempt",
            refusals.len()
        );
        let others: Vec<_> = logs
            .matching(&[&tag(loser_id)])
            .into_iter()
            .filter(|line| !line.contains("refused this session"))
            .collect();
        assert!(
            others.len() <= 1 && others.iter().all(|line| line.contains("peer runs")),
            "the refused client logs more than its throttled refusals: {others:#?}"
        );
        assert!(refusals[0].contains("a session for this key is live from"), "{refusals:#?}");
        assert!(refusals[0].contains("use --take-over"), "{refusals:#?}");
        let server_lines = logs.matching(&["refusing a second main session"]);
        let with_reason = logs.matching(&["a session for this key is live from"]);
        assert_eq!(
            with_reason.len(),
            refusals.len() + server_lines.len(),
            "the reason is logged beyond the throttled lines: {with_reason:#?}"
        );
        assert!(
            (1..=max_lines).contains(&server_lines.len()),
            "{server_lines:#?}"
        );
        assert!(logs.matching(&["taken over"]).is_empty());
        for c in clients {
            c.abort();
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn two_main_clients_over_ws_settle_on_the_first() {
    settle_on_the_first(Kind::Ws, "settle-ws").await;
}

#[tokio::test]
async fn two_main_clients_over_sse_settle_on_the_first() {
    settle_on_the_first(Kind::Sse, "settle-sse").await;
}

/// The bumped client logs why, waits out `reconnect.bumped_backoff_ms`, and
/// comes back without taking over, so it is refused and the newcomer keeps
/// its session.
#[tokio::test]
async fn take_over_bumps_the_incumbent_once_and_it_backs_off() {
    let logs = Logs::capture();
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("bump");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let server = spawn_server(server(&fx, &echo)).await;
        let (a_sock, b_sock) = (fx.path("a.sock"), fx.path("b.sock"));
        let bumped_backoff = Duration::from_millis(2_000);

        let a_proxy = FaultProxy::start(server).await.unwrap();
        let mut a_cfg = client(&fx, &a_sock, &echo);
        a_cfg.tuning.session.take_over = true;
        a_cfg.tuning.reconnect.bumped_backoff_ms = bumped_backoff.as_millis() as u64;
        let a = dial_loop(a_proxy.url(), TransportKind::Ws, a_cfg, "A");
        let mut via_a = forwarded(&a_sock).await;

        let mut b_cfg = client(&fx, &b_sock, &echo);
        b_cfg.tuning.session.take_over = true;
        let b = dial_loop(format!("http://{server}"), TransportKind::Ws, b_cfg, "B");
        let mut via_b = forwarded(&b_sock).await;
        let bumped_at = Instant::now();
        assert_closed(&mut via_a, BOUND).await;

        let bumped = logs.matching(&[&tag("A"), "taken over by"]);
        assert_eq!(bumped.len(), 1, "{bumped:#?}");
        assert!(bumped[0].contains("not reconnecting for"), "{bumped:#?}");
        assert_eq!(logs.matching(&["is taken over by"]).len(), 1);
        assert_eq!(logs.matching(&[&tag("B"), "took over the live one"]).len(), 1);

        let came_back = timeout(BOUND, async {
            while a_proxy.stats().opened < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            bumped_at.elapsed()
        })
        .await
        .expect("the bumped client never came back");
        assert!(
            came_back >= bumped_backoff - Duration::from_millis(100),
            "the bumped client redialed {came_back:?} after the bump, before its {bumped_backoff:?} backoff"
        );
        timeout(BOUND, async {
            while logs.matching(&[&tag("A"), "refused this session"]).is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the bumped client was not refused on its return");
        assert_echo(&mut via_b, b"the newcomer kept its session").await;
        assert_eq!(logs.matching(&["is taken over by"]).len(), 1, "a second bump");
        assert!(!a_sock.exists() || UnixStream::connect(&a_sock).await.is_err());
        a.abort();
        b.abort();
    })
    .await
    .expect("test timed out");
}

/// An incumbent behind a frozen route holds the slot only until the server's
/// dead-peer deadline ends it; the refused newcomer then gets in on retry.
#[tokio::test]
async fn a_frozen_incumbent_is_cleared_within_the_dead_peer_bound() {
    let logs = Logs::capture();
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("frozen-inc");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let server = spawn_server(server(&fx, &echo)).await;
        let (a_sock, b_sock) = (fx.path("a.sock"), fx.path("b.sock"));

        let proxy = FaultProxy::start(server).await.unwrap();
        let a = dial_loop(
            proxy.url(),
            TransportKind::Ws,
            client(&fx, &a_sock, &echo),
            "A",
        );
        let _via_a = forwarded(&a_sock).await;
        let b = dial_loop(
            format!("http://{server}"),
            TransportKind::Ws,
            client(&fx, &b_sock, &echo),
            "B",
        );
        timeout(BOUND, async {
            while logs
                .matching(&[&tag("B"), "refused this session"])
                .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the newcomer was not refused while the incumbent lived");

        proxy.freeze();
        let frozen_at = Instant::now();
        let latest = ms(FAST.dead_peer_timeout_ms + BACKOFF_MAX_MS) + Duration::from_secs(1);
        wait_for_path(&b_sock).await;
        let after = frozen_at.elapsed();
        assert!(
            after >= ms(FAST.dead_peer_timeout_ms - FAST.keepalive_interval_ms),
            "the newcomer got in {after:?} after the freeze, before the dead-peer bound"
        );
        assert!(
            after <= latest,
            "the newcomer got in only {after:?} after the freeze"
        );
        let _via_b = forwarded(&b_sock).await;
        a.abort();
        b.abort();
    })
    .await
    .expect("test timed out");
}

/// A refused newcomer whose forward listens at the incumbent's own unix path
/// never binds it: binding unlinks the path, which would cut the incumbent's
/// listener off.
#[tokio::test]
async fn a_refused_newcomer_never_binds_its_forwards() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("no-steal");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let server = spawn_server(server(&fx, &echo)).await;
        let shared = fx.path("shared.sock");

        let a = dial_loop(
            format!("http://{server}"),
            TransportKind::Ws,
            client(&fx, &shared, &echo),
            "A",
        );
        let mut held = forwarded(&shared).await;
        let proxy = FaultProxy::start(server).await.unwrap();
        let b = dial_loop(
            proxy.url(),
            TransportKind::Ws,
            client(&fx, &shared, &echo),
            "B",
        );
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until {
            let mut fresh = connect_unix(&shared).await;
            assert_echo(&mut fresh, b"through the incumbent").await;
        }
        assert!(proxy.stats().opened >= 3, "the newcomer barely retried");
        assert_echo(&mut held, b"still through the incumbent").await;
        a.abort();
        b.abort();
    })
    .await
    .expect("test timed out");
}

/// The server's verdict on one client session.
async fn verdict(url: &str, cfg: &SessionConfig) -> anyhow::Result<session::Session> {
    let t = WsClientTransport::connect(url, &cfg.tuning).await?;
    session::establish(Box::new(t), cfg, Role::Initiator).await
}

fn bye_of(res: anyhow::Result<session::Session>) -> Bye {
    match res {
        Ok(_) => panic!("the session was admitted"),
        Err(e) => e
            .downcast_ref::<Bye>()
            .unwrap_or_else(|| panic!("refused without a reason: {e:#}"))
            .clone(),
    }
}

/// The incumbent's own client reconnecting after a drop the server has not
/// noticed replaces it at once, while another client is still refused.
#[tokio::test]
async fn the_same_client_reconnecting_supersedes_its_lost_session() {
    let logs = Logs::capture();
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("same-client");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let slow = MuxConfig {
            keepalive_interval_ms: 1_000,
            dead_peer_timeout_ms: 8_000,
            ..MuxConfig::DEFAULT
        };
        let mut server_cfg = server(&fx, &echo);
        server_cfg.tuning.mux = slow;
        let server = spawn_server(server_cfg).await;
        let url = format!("http://{server}");
        let mut a_cfg = client(&fx, &fx.path("a.sock"), &echo);
        a_cfg.tuning.mux = slow;

        let proxy = FaultProxy::start(server).await.unwrap();
        let a = spawn_client(proxy.url(), Kind::Ws, a_cfg.clone());
        let _via_a = forwarded(&fx.path("a.sock")).await;
        proxy.freeze();

        let mut other = client(&fx, &fx.path("c.sock"), &echo);
        other.tuning.mux = slow;
        let refused = bye_of(verdict(&url, &other).await);
        assert_eq!(refused.cause, Cause::Refused, "{refused}");

        let started = Instant::now();
        let again = verdict(&url, &a_cfg)
            .await
            .expect("the same client was not let back in");
        assert!(started.elapsed() < ms(slow.dead_peer_timeout_ms) / 4);
        let replaced = logs.matching(&["replaced a lost one", "same client"]);
        assert_eq!(replaced.len(), 1, "{:#?}", logs.lines());
        drop(again);
        a.abort();
    })
    .await
    .expect("test timed out");
}

/// A pre-admission client (no record) is never sent a verdict: a newcomer
/// is just hung up on, and an idle one, which never pings, holds the slot
/// only until it has gone unheard for the dead-peer bound.
#[tokio::test]
async fn an_older_client_is_hung_up_on_and_an_idle_one_is_superseded() {
    let logs = Logs::capture();
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("older");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let server = spawn_server(server(&fx, &echo)).await;
        let url = format!("http://{server}");

        let older = || async {
            let t = WsClientTransport::connect(&url, &Config::DEFAULT)
                .await
                .unwrap();
            SecureChannel::initiator(Box::new(t), &fx.client.private, &fx.server.public, &[])
                .await
                .unwrap()
        };
        let mut idle = older().await;
        let since = Instant::now();

        let a_sock = fx.path("a.sock");
        let refused = bye_of(verdict(&url, &client(&fx, &a_sock, &echo)).await);
        assert_eq!(refused.cause, Cause::Refused);

        let a = dial_loop(
            url.clone(),
            TransportKind::Ws,
            client(&fx, &a_sock, &echo),
            "A",
        );
        wait_for_path(&a_sock).await;
        assert!(since.elapsed() >= ms(FAST.dead_peer_timeout_ms));
        let mut via_a = forwarded(&a_sock).await;
        let superseded = logs.matching(&["the session from", "not heard from for"]);
        assert_eq!(superseded.len(), 1, "{:#?}", logs.lines());
        let frames = timeout(BOUND, async {
            let mut frames = Vec::new();
            while let Ok(Some(bytes)) = idle.recv().await {
                frames.push(Frame::decode(&bytes));
            }
            frames
        })
        .await
        .expect("the superseded older client's connection stayed open");
        assert!(
            frames
                .iter()
                .all(|f| !matches!(f, Ok(Frame::Bye(_)) | Ok(Frame::Admitted(_)))),
            "an older client was sent an admission frame: {frames:?}"
        );

        let mut newcomer = older().await;
        let frames = timeout(BOUND, async {
            let mut frames = Vec::new();
            while let Ok(Some(bytes)) = newcomer.recv().await {
                frames.push(Frame::decode(&bytes));
            }
            frames
        })
        .await
        .expect("a refused older client was not hung up on");
        assert!(
            frames
                .iter()
                .all(|f| !matches!(f, Ok(Frame::Bye(_)) | Ok(Frame::Admitted(_)))),
            "an older client was sent an admission frame: {frames:?}"
        );
        assert_echo(&mut via_a, b"the incumbent kept its session").await;
        let _still = forwarded(&a_sock).await;
        assert!(!a.is_finished());
        a.abort();
    })
    .await
    .expect("test timed out");
}

/// A one-off client (no reconnect) that is refused exits with the reason.
#[tokio::test]
async fn a_refused_one_off_client_fails_with_the_reason() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("one-off");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let server = spawn_server(server(&fx, &echo)).await;
        let url = format!("http://{server}");
        let a = dial_loop(
            url.clone(),
            TransportKind::Ws,
            client(&fx, &fx.path("a.sock"), &echo),
            "A",
        );
        let _via_a = forwarded(&fx.path("a.sock")).await;

        let mut once = client(&fx, &fx.path("b.sock"), &echo);
        once.tuning.reconnect.enabled = false;
        let res = timeout(BOUND, connect::dial_loop(&url, TransportKind::Ws, &once))
            .await
            .expect("a refused one-off client kept going");
        let err = res.expect_err("a refused one-off client succeeded");
        let bye = err.downcast_ref::<Bye>().expect("no reason");
        assert_eq!(bye.cause, Cause::Refused);
        assert!(!fx.path("b.sock").exists());
        a.abort();
    })
    .await
    .expect("test timed out");
}

/// Side sessions own no forwards on either side, coexist with the main
/// session and with each other, and never bump it, even asking to take
/// over; their own streams dial through the server's allow-list.
#[tokio::test]
async fn side_sessions_coexist_and_own_no_forwards() {
    let logs = Logs::capture();
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("side");
        let echo_s = fx.path("echo-s.sock");
        let echo_c = fx.path("echo-c.sock");
        let _echo_s = echo_server(&echo_s);
        let _echo_c = echo_server(&echo_c);
        let srv_sock = fx.path("srv.sock");
        let mut server_cfg = fx.server_cfg(vec![unix_forward(&srv_sock, &echo_c)], &[&echo_s]);
        server_cfg.tuning = tuning();
        let server = spawn_server(server_cfg).await;
        let url = format!("http://{server}");

        let m_sock = fx.path("m.sock");
        let mut m_cfg = fx.client_cfg(vec![unix_forward(&m_sock, &echo_s)], &[&echo_c]);
        m_cfg.tuning = tuning();
        let m = dial_loop(url.clone(), TransportKind::Ws, m_cfg, "M");
        let mut via_m = forwarded(&m_sock).await;

        let mut sides = Vec::new();
        for (i, take_over) in [(1, false), (2, true)] {
            let listen = fx.path(&format!("s{i}.sock"));
            let mut cfg = fx.client_cfg(vec![unix_forward(&listen, &echo_s)], &[]);
            cfg.tuning = tuning();
            cfg.role = SessionRole::Side;
            cfg.tuning.session.take_over = take_over;
            let session = verdict(&url, &cfg)
                .await
                .expect("a side session was refused");
            let mux = session.mux.clone();
            let run = tokio::spawn({
                let cfg = cfg.clone();
                async move {
                    session::run(session, &cfg, SessionRole::Side, std::future::pending()).await
                }
            });
            sides.push((listen, mux, run));
        }

        tokio::time::sleep(Duration::from_millis(300)).await;
        for (listen, mux, run) in &sides {
            assert!(!listen.exists(), "a side session bound its forward");
            assert!(!mux.is_down() && !run.is_finished(), "a side session ended");
            let mut stream = mux.open(format!("unix:{}", echo_s.display())).await;
            stream.write_all(b"side stream").await.unwrap();
            let mut got = [0u8; 11];
            timeout(BOUND, stream.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&got, b"side stream");
            let mut refused = mux.open(format!("unix:{}", echo_c.display())).await;
            let mut buf = [0u8; 1];
            let read = timeout(BOUND, refused.read(&mut buf)).await.unwrap();
            assert!(
                matches!(read, Ok(0) | Err(_)),
                "dialed a non-allowed endpoint"
            );
        }
        for _ in 0..3 {
            let _through_main = forwarded(&srv_sock).await;
        }
        assert_echo(&mut via_m, b"the main session is untouched").await;
        assert!(!m.is_finished());
        assert!(
            logs.matching(&["taken over"]).is_empty(),
            "{:#?}",
            logs.lines()
        );
        assert!(logs
            .matching(&["refusing a second main session"])
            .is_empty());
        assert_eq!(
            logs.matching(&["side session from", "established"]).len(),
            2
        );
        m.abort();
    })
    .await
    .expect("test timed out");
}

/// A side session never becomes a main one: a server from before admission
/// would make it so, so the client stops before the handshake message that
/// would establish it there. It stops short of a server that does not report
/// refusals too, since its stream goes to an endpoint chosen per call. A
/// main session still opens.
#[tokio::test]
async fn a_side_session_stops_short_of_a_server_without_admission() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("side-old");
        let before_admission = Hello {
            liveness: true,
            record: Some(Record {
                protocol: PROTOCOL,
                build: "older".into(),
                transport: "mem".into(),
                window: Some(MuxConfig::DEFAULT.receive_window_bytes),
                admission: false,
                role: None,
                instance: None,
                take_over: false,
                pong: false,
                refusals: false,
            }),
        };
        let before_refusals = Hello {
            record: before_admission.record.clone().map(|r| Record {
                admission: true,
                ..r
            }),
            ..before_admission.clone()
        };
        for (server_hello, roles) in [
            (Vec::new(), &[SessionRole::Side, SessionRole::Main][..]),
            (
                before_admission.encode(),
                &[SessionRole::Side, SessionRole::Main],
            ),
            (before_refusals.encode(), &[SessionRole::Side]),
        ] {
            for &role in roles {
                let mut cfg = fx.client_cfg(vec![], &[]);
                cfg.role = role;
                let (a, b) = mem::duplex();
                let (client, server) = tokio::join!(
                    session::open(Box::new(a), &cfg, Role::Initiator),
                    SecureChannel::responder(
                        Box::new(b),
                        &fx.server.private,
                        &fx.client.public,
                        &server_hello
                    ),
                );
                match role {
                    SessionRole::Side => {
                        let err = client.err().expect("a side session opened");
                        assert!(
                            format!("{err:#}").contains("predates side sessions"),
                            "{err:#}"
                        );
                        assert!(err.downcast_ref::<session::OldServer>().is_some());
                        assert!(server.is_err(), "the server established the side session");
                    }
                    SessionRole::Main => {
                        client.expect("a main session did not open");
                        server.expect("the server did not establish a main session");
                    }
                }
            }
        }
    })
    .await
    .expect("test timed out");
}

/// A free loopback TCP address.
fn free_tcp() -> String {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    probe.local_addr().unwrap().to_string()
}

/// A server whose one forward listens on TCP at `listen` and dials `echo` on
/// the main client.
fn tcp_forward_server(fx: &Fixture, listen: &str, echo: &Path) -> SessionConfig {
    let forward = Forward {
        listen: Endpoint::Tcp(listen.to_string()),
        dial_on_peer: unix(echo),
    };
    let mut cfg = fx.server_cfg(vec![forward], &[]);
    cfg.tuning = tuning();
    cfg
}

/// A main client with no forwards of its own that lets the server dial `echo`.
fn dialer(fx: &Fixture, echo: &Path) -> SessionConfig {
    let mut cfg = fx.client_cfg(vec![], &[echo]);
    cfg.tuning = tuning();
    cfg
}

/// Waits for the server's forward to be bound for the process.
async fn bound_once(events: &mut UnboundedReceiver<Event>) {
    timeout(BOUND, async {
        while events.recv().await.expect("no events").event != EventKind::ForwardBound {}
    })
    .await
    .expect("the server's forward was never bound");
}

/// A new connection to the server's forward goes to the newcomer's session,
/// and the forward's listener, bound once for the process, was neither
/// released nor bound again across the takeover.
async fn assert_handed_over(
    listen: &str,
    newcomer: &JoinHandle<anyhow::Result<()>>,
    events: &mut UnboundedReceiver<Event>,
) {
    let mut fresh = connect_tcp(listen).await;
    assert_echo(&mut fresh, b"via the newcomer").await;
    assert!(!newcomer.is_finished(), "the newcomer's session ended");
    while let Ok(e) = events.try_recv() {
        assert!(
            !matches!(
                e.event,
                EventKind::ForwardBound | EventKind::ForwardUnbound | EventKind::ForwardBindFailed
            ),
            "{e:#?}"
        );
    }
}

#[tokio::test]
async fn take_over_hands_the_servers_forward_to_the_newcomer() {
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("handoff");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let listen = free_tcp();
        let server_cfg = tcp_forward_server(&fx, &listen, &echo);
        let mut events = server_cfg.events.subscribe();
        let server = spawn_server(server_cfg).await;
        let url = format!("http://{server}");

        let a = dial_loop(url.clone(), TransportKind::Ws, dialer(&fx, &echo), "A");
        let mut old = connect_tcp(&listen).await;
        assert_echo(&mut old, b"via the first session").await;
        bound_once(&mut events).await;

        let mut b_cfg = dialer(&fx, &echo);
        b_cfg.tuning.session.take_over = true;
        let b = spawn_client(url, Kind::Ws, b_cfg);
        assert_closed(&mut old, BOUND).await;
        assert_handed_over(&listen, &b, &mut events).await;
        a.abort();
        b.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn a_reconnect_of_the_same_client_takes_the_servers_forward_back() {
    let logs = Logs::capture();
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("handback");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let slow = MuxConfig {
            keepalive_interval_ms: 1_000,
            dead_peer_timeout_ms: 8_000,
            ..MuxConfig::DEFAULT
        };
        let listen = free_tcp();
        let mut server_cfg = tcp_forward_server(&fx, &listen, &echo);
        server_cfg.tuning.mux = slow;
        let mut events = server_cfg.events.subscribe();
        let server = spawn_server(server_cfg).await;
        let mut a_cfg = dialer(&fx, &echo);
        a_cfg.tuning.mux = slow;

        let proxy = FaultProxy::start(server).await.unwrap();
        let lost = spawn_client(proxy.url(), Kind::Ws, a_cfg.clone());
        let mut old = connect_tcp(&listen).await;
        assert_echo(&mut old, b"via the first session").await;
        bound_once(&mut events).await;
        proxy.freeze();

        let again = spawn_client(format!("http://{server}"), Kind::Ws, a_cfg);
        assert_closed(&mut old, BOUND).await;
        assert_handed_over(&listen, &again, &mut events).await;
        assert_eq!(
            logs.matching(&["replaced a lost one", "same client"]).len(),
            1
        );
        lost.abort();
        again.abort();
    })
    .await
    .expect("test timed out");
}

/// New connections to the server's forward go to the newcomer's session at
/// once, though telling the stalled incumbent why waits behind its backlog.
#[tokio::test]
async fn a_newcomer_gets_new_connections_while_a_stalled_incumbents_bye_drains() {
    let logs = Logs::capture();
    timeout(TEST_TIMEOUT, async {
        let fx = Fixture::new("stalled");
        let echo = fx.path("echo.sock");
        let _echo = echo_server(&echo);
        let slow = MuxConfig {
            keepalive_interval_ms: 1_000,
            dead_peer_timeout_ms: 8_000,
            ..MuxConfig::DEFAULT
        };
        let listen = free_tcp();
        let mut server_cfg = tcp_forward_server(&fx, &listen, &echo);
        server_cfg.tuning.mux = slow;
        server_cfg.tuning.session.takeover_timeout_ms = 1_000;
        let mut events = server_cfg.events.subscribe();
        let server = spawn_server(server_cfg).await;

        let window = 256 * 1024 * 1024;
        let mut a_cfg = dialer(&fx, &echo);
        a_cfg.tuning.mux = MuxConfig {
            receive_window_bytes: window,
            ..slow
        };
        let proxy = FaultProxy::start(server).await.unwrap();
        let a = spawn_client(proxy.url(), Kind::Ws, a_cfg);
        let mut old = connect_tcp(&listen).await;
        assert_echo(&mut old, b"via the first session").await;
        bound_once(&mut events).await;
        proxy.freeze();

        let (_rd, mut wr) = old.into_split();
        let written = Arc::new(AtomicU64::new(0));
        let pump = tokio::spawn({
            let written = written.clone();
            async move {
                let chunk = vec![0u8; 64 * 1024];
                while wr.write_all(&chunk).await.is_ok() {
                    written.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                }
            }
        });
        let stalled_at = timeout(BOUND, async {
            let mut last = 0;
            loop {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let now = written.load(Ordering::Relaxed);
                if now == last {
                    return now;
                }
                last = now;
            }
        })
        .await
        .expect("the backlog never stalled");
        assert!(
            stalled_at < u64::from(window),
            "the window, not the link, stopped the backlog"
        );

        let mut b_cfg = dialer(&fx, &echo);
        b_cfg.tuning.mux = slow;
        b_cfg.tuning.session.take_over = true;
        let b = spawn_client(format!("http://{server}"), Kind::Ws, b_cfg);
        timeout(BOUND, async {
            while logs.matching(&["took over the live one"]).is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the newcomer was not admitted: {:#?}", logs.lines()));
        assert_handed_over(&listen, &b, &mut events).await;
        assert_eq!(logs.matching(&["is taken over by"]).len(), 1);
        pump.abort();
        a.abort();
        b.abort();
    })
    .await
    .expect("test timed out");
}
