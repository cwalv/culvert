//! A forward proxy that accepts the connection and never answers `CONNECT`
//! is bounded by `transport.setup_timeout_ms`. Its own test binary, since the
//! proxy is chosen through the process environment.

use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::{timeout, Instant};

use culvert::cli::TransportKind;
use culvert::config::Config;
use culvert::connect;

const BOUND: Duration = Duration::from_secs(5);
const SETUP: Duration = Duration::from_millis(500);

#[tokio::test]
async fn a_proxy_that_never_answers_connect_times_out_a_ws_dial() {
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    std::env::set_var(
        "http_proxy",
        format!("http://{}", proxy.local_addr().unwrap()),
    );
    let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
    let proxy = tokio::spawn(async move {
        let mut held = vec![];
        while let Ok((conn, _)) = proxy.accept().await {
            held.push(conn);
            let _ = accepted_tx.send(());
        }
    });

    let mut tuning = Config::default();
    tuning.transport.setup_timeout_ms = SETUP.as_millis() as u64;
    let started = Instant::now();
    let dial = tokio::spawn(async move {
        connect::dial("http://127.0.0.1:9", TransportKind::Ws, &tuning).await
    });
    timeout(BOUND, accepted_rx.recv())
        .await
        .expect("the ws dial never reached the proxy");
    let res = timeout(BOUND, dial)
        .await
        .expect("a CONNECT the proxy never answers hung the dial")
        .unwrap();
    let msg = format!("{:#}", res.err().expect("a silent proxy set up ws"));
    assert!(msg.contains("timed out"), "{msg}");
    assert!(
        started.elapsed() >= SETUP,
        "gave up after {:?}",
        started.elapsed()
    );
    proxy.abort();
}
