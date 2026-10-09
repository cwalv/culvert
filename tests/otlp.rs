//! Events exported as OTLP/HTTP JSON log records to a local mock collector.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::Router;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::time::{timeout, Instant};

use culvert::config::OtlpConfig;
use culvert::events::{Cause, Events, Kind, Scope, Side};
use culvert::session::{self, Role};
use culvert::transport::mem;

mod stack;
use stack::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct Collector {
    bodies: mpsc::UnboundedSender<Value>,
    /// Requests answered 503 before the collector takes any.
    refuse: Arc<AtomicU32>,
}

async fn logs(State(c): State<Collector>, body: String) -> StatusCode {
    let refused = c
        .refuse
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
        .is_ok();
    if refused {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    let _ = c
        .bodies
        .send(serde_json::from_str(&body).expect("not JSON"));
    StatusCode::OK
}

/// A collector on a loopback port answering its first `refuse` requests 503.
async fn collector(refuse: u32) -> (SocketAddr, mpsc::UnboundedReceiver<Value>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let state = Collector {
        bodies: tx,
        refuse: Arc::new(AtomicU32::new(refuse)),
    };
    let app = Router::new()
        .route("/v1/logs", post(logs))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    (addr, rx)
}

fn otlp(addr: SocketAddr) -> OtlpConfig {
    OtlpConfig {
        endpoint: format!("http://{addr}/v1/logs"),
        timeout_ms: 2_000,
        batch_interval_ms: 50,
        ..OtlpConfig::DEFAULT
    }
}

/// The records of every body until one carries `want`.
async fn records_until(rx: &mut mpsc::UnboundedReceiver<Value>, want: &str) -> Vec<Value> {
    let mut records = Vec::new();
    timeout(BOUND, async {
        loop {
            let body = rx.recv().await.expect("the collector is gone");
            let resource = &body["resourceLogs"][0];
            let service = &resource["resource"]["attributes"][0];
            assert_eq!(service["key"], "service.name");
            assert_eq!(service["value"]["stringValue"], "culvert");
            let batch = resource["scopeLogs"][0]["logRecords"].as_array().unwrap();
            records.extend(batch.iter().cloned());
            if batch.iter().any(|r| r["body"]["stringValue"] == want) {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {want} record reached the collector"));
    records
}

fn attr<'a>(record: &'a Value, key: &str) -> Option<&'a Value> {
    record["attributes"]
        .as_array()?
        .iter()
        .find(|a| a["key"] == key)
        .map(|a| &a["value"])
}

/// A session's events reach the collector as log records, after it
/// refused the first POST: the batch is held and retried.
#[tokio::test]
async fn events_reach_the_collector_and_survive_a_refused_post() {
    timeout(TEST_TIMEOUT, async {
        let (addr, mut bodies) = collector(1).await;
        let fx = Fixture::new("otlp");
        let client = fx.client_cfg(vec![], &[]);
        let server = fx.server_cfg(vec![], &[]);
        let export = tokio::spawn({
            let events = client.events.clone();
            async move {
                events
                    .exporting(&otlp(addr), std::future::pending::<()>())
                    .await
            }
        });
        tokio::task::yield_now().await;
        let (a, b) = mem::duplex();
        let (ours, _theirs) = tokio::join!(
            session::establish(Box::new(a), &client, Role::Initiator),
            session::establish(Box::new(b), &server, Role::Responder),
        );
        let ours = ours.unwrap();
        let id = ours.scope().session().unwrap().to_string();
        let up = records_until(&mut bodies, "session_up").await;
        let up = up
            .iter()
            .find(|r| r["body"]["stringValue"] == "session_up")
            .unwrap();
        assert_eq!(up["severityText"], "INFO");
        assert_eq!(attr(up, "session").unwrap()["stringValue"], id.as_str());
        assert_eq!(attr(up, "side").unwrap()["stringValue"], "client");
        assert_eq!(attr(up, "transport").unwrap()["stringValue"], "mem");
        assert!(attr(up, "cause").is_none(), "null fields are left out");
        assert!(up["timeUnixNano"].as_str().unwrap().parse::<u64>().unwrap() > 0);

        drop(ours);
        let down = records_until(&mut bodies, "session_down").await;
        let down = down.last().unwrap();
        assert_eq!(attr(down, "cause").unwrap()["stringValue"], "stopped");
        export.abort();
    })
    .await
    .expect("test timed out");
}

/// Export never holds events without bound: against a collector that
/// never answers, events beyond `events.otlp.queue_max_events` and the one
/// batch being sent are dropped and counted, and emitting stays immediate.
#[tokio::test]
async fn a_stalled_collector_costs_dropped_events_not_memory_or_time() {
    timeout(TEST_TIMEOUT, async {
        let mute = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = mute.local_addr().unwrap();
        let held = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Ok((sock, _)) = mute.accept().await {
                conns.push(sock);
            }
        });
        let otlp_cfg = OtlpConfig {
            timeout_ms: 20_000,
            batch_max_events: 2,
            queue_max_events: 4,
            ..otlp(addr)
        };
        let held_at_most = otlp_cfg.queue_max_events + otlp_cfg.batch_max_events;
        let events = Arc::new(Events::to(std::io::sink()));
        let export = tokio::spawn({
            let events = events.clone();
            async move {
                events
                    .exporting(&otlp_cfg, std::future::pending::<()>())
                    .await
            }
        });
        tokio::task::yield_now().await;
        let fx = Fixture::new("otlp-stall");
        let mut cfg = fx.client_cfg(vec![], &[]);
        cfg.events = events.clone();
        let started = tokio::time::Instant::now();
        let emitted = 50;
        for _ in 0..emitted {
            let (a, _b) = mem::duplex();
            cfg.tuning.session.handshake_timeout_ms = 1;
            assert!(session::establish(Box::new(a), &cfg, Role::Initiator)
                .await
                .is_err());
            tokio::task::yield_now().await;
        }
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(
            events.dropped() >= emitted - u64::from(held_at_most),
            "{} of {emitted} dropped",
            events.dropped()
        );
        export.abort();
        held.abort();
    })
    .await
    .expect("test timed out");
}

/// Arrival times of the requests a collector that refuses them all gets.
async fn refusing_collector() -> (SocketAddr, mpsc::UnboundedReceiver<Instant>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let app = Router::new().route(
        "/v1/logs",
        post(move || {
            let tx = tx.clone();
            async move {
                let _ = tx.send(Instant::now());
                StatusCode::SERVICE_UNAVAILABLE
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    (addr, rx)
}

/// A collector that keeps failing is retried ever less often: each retry
/// waits twice as long as the one before.
#[tokio::test]
async fn retries_of_a_failing_collector_back_off() {
    timeout(TEST_TIMEOUT, async {
        let (addr, mut posts) = refusing_collector().await;
        let cfg = OtlpConfig {
            batch_interval_ms: 20,
            retry_max_ms: 10_000,
            ..otlp(addr)
        };
        let events = Arc::new(Events::to(std::io::sink()));
        let export = tokio::spawn({
            let events = events.clone();
            async move { events.exporting(&cfg, std::future::pending::<()>()).await }
        });
        tokio::task::yield_now().await;
        Scope::new(&events, Side::Client).emit(Kind::SessionUp, |_| {});
        let mut at = Vec::new();
        for _ in 0..5 {
            at.push(timeout(BOUND, posts.recv()).await.unwrap().unwrap());
        }
        let gaps: Vec<Duration> = at.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(gaps[3] >= gaps[0] * 3, "{gaps:?}");
        export.abort();
    })
    .await
    .expect("test timed out");
}

/// Events still held when the work they come from ends are sent before
/// `exporting` returns, without waiting out the batch interval.
#[tokio::test]
async fn the_last_events_are_sent_when_the_work_ends() {
    timeout(TEST_TIMEOUT, async {
        let (addr, mut bodies) = collector(0).await;
        let cfg = OtlpConfig {
            batch_interval_ms: 60_000,
            ..otlp(addr)
        };
        let events = Arc::new(Events::to(std::io::sink()));
        let scope = Scope::new(&events, Side::Client);
        let work = async {
            scope.emit(Kind::SessionUp, |_| {});
            tokio::task::yield_now().await;
            scope.emit(Kind::SessionDown, |e| e.cause = Some(Cause::SetupFailed));
        };
        let started = Instant::now();
        events.exporting(&cfg, work).await;
        assert!(started.elapsed() < Duration::from_secs(5));
        let records = records_until(&mut bodies, "session_down").await;
        let down = records.last().unwrap();
        assert_eq!(attr(down, "cause").unwrap()["stringValue"], "setup_failed");
    })
    .await
    .expect("test timed out");
}
