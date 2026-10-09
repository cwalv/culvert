//! Transport setup through a link that black-holes it: every attempt ends at
//! `transport.setup_timeout_ms`, and `--transport auto` falls back to sse.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::broadcast;
use tokio::time::{timeout, Instant};

use culvert::cli::TransportKind;
use culvert::config::Config;
use culvert::connect;
use culvert::faultproxy::{Event, FaultProxy};
use culvert::forward::DialPolicy;
use culvert::keys;
use culvert::serve;
use culvert::session::{self, Role, SessionConfig};
use culvert::transport::http::HttpClientTransport;

mod stack;
use stack::quiet;

const BOUND: Duration = Duration::from_secs(5);
const SETUP: Duration = Duration::from_millis(500);

struct Fixture {
    server: SocketAddr,
    client: SessionConfig,
}

async fn fixture() -> Fixture {
    let server_kp = keys::generate().unwrap();
    let client_kp = keys::generate().unwrap();
    let policy = Arc::new(DialPolicy::parse(&[]).unwrap());
    let server_cfg = quiet(SessionConfig::new(
        server_kp.private.clone(),
        client_kp.public.clone(),
        vec![],
        policy.clone(),
        Config::default(),
    ));
    let mut tuning = Config::default();
    tuning.transport.setup_timeout_ms = SETUP.as_millis() as u64;
    tuning.reliable.redial_backoff_initial_ms = 50;
    tuning.reliable.redial_backoff_max_ms = 100;
    let client = quiet(SessionConfig::new(
        client_kp.private,
        server_kp.public,
        vec![],
        policy,
        tuning,
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let link = server_cfg.tuning.transport.clone();
    tokio::spawn(
        async move { serve::listen(listener, serve::router("", server_cfg), &link).await },
    );
    Fixture { server, client }
}

async fn next_opened(events: &mut broadcast::Receiver<Event>, within: Duration) -> Option<u64> {
    timeout(within, async {
        loop {
            if let Event::Opened(id) = events.recv().await.unwrap() {
                return id;
            }
        }
    })
    .await
    .ok()
}

#[tokio::test]
async fn a_hung_ws_setup_times_out_and_auto_falls_back_to_sse() {
    let fx = fixture().await;
    let proxy = FaultProxy::start(fx.server).await.unwrap();
    let mut events = proxy.events();
    proxy.freeze();

    let started = Instant::now();
    let dial = {
        let (url, tuning) = (proxy.url(), fx.client.tuning.clone());
        tokio::spawn(async move { connect::dial(&url, TransportKind::Auto, &tuning).await })
    };
    next_opened(&mut events, BOUND)
        .await
        .expect("the ws attempt never dialed");
    next_opened(&mut events, BOUND)
        .await
        .expect("auto never fell back to sse");
    assert!(
        started.elapsed() >= SETUP,
        "fell back after {:?}",
        started.elapsed()
    );
    proxy.thaw();

    let t = timeout(BOUND, dial)
        .await
        .expect("the sse dial hung after the thaw")
        .unwrap()
        .expect("the sse fallback failed");
    assert_eq!(t.name(), "sse");
    let mux = timeout(BOUND, session::establish(t, &fx.client, Role::Initiator))
        .await
        .expect("handshake hung")
        .expect("handshake over the sse fallback failed")
        .mux;
    assert!(!mux.is_down());
}

#[tokio::test]
async fn a_hung_ws_setup_fails_a_forced_ws_dial_with_a_timeout() {
    let fx = fixture().await;
    let proxy = FaultProxy::start(fx.server).await.unwrap();
    proxy.freeze();
    let started = Instant::now();
    let res = timeout(
        BOUND,
        connect::dial(&proxy.url(), TransportKind::Ws, &fx.client.tuning),
    )
    .await
    .expect("a hung ws setup never timed out");
    let msg = format!("{:#}", res.err().expect("a frozen link set up ws"));
    assert!(msg.contains("timed out"), "{msg}");
    assert!(started.elapsed() >= SETUP);
}

/// A `/poll` that resumes an sse session is bounded too: on a black-holed
/// route the client keeps redialing instead of waiting on one forever.
#[tokio::test]
async fn a_hung_sse_redial_times_out_and_is_retried() {
    let fx = fixture().await;
    let proxy = FaultProxy::start(fx.server).await.unwrap();
    let mut events = proxy.events();
    let t = HttpClientTransport::connect(&proxy.url(), &fx.client.tuning)
        .await
        .unwrap();
    let mux = timeout(
        BOUND,
        session::establish(Box::new(t), &fx.client, Role::Initiator),
    )
    .await
    .expect("handshake hung")
    .unwrap();
    while events.try_recv().is_ok() {}

    proxy.freeze();
    proxy.cut();
    let first = next_opened(&mut events, BOUND)
        .await
        .expect("the client never redialed");
    let retried = next_opened(&mut events, SETUP * 4).await;
    assert!(
        retried.is_some_and(|id| id > first),
        "the redial after {first} hung past transport.setup_timeout_ms"
    );
    drop(mux);
}
