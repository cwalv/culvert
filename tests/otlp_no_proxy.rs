//! The OTLP export dials its collector directly even with `http_proxy` set
//! for the tunnel: the egress proxy is for the link to the server, and a
//! loopback collector behind it is unreachable. Its own test binary, since
//! it sets the process's proxy variables.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::routing::post;
use axum::Router;
use tokio::sync::mpsc;
use tokio::time::timeout;

use culvert::config::OtlpConfig;
use culvert::events::Events;
use culvert::session::{self, Role};
use culvert::transport::mem;

mod stack;
use stack::*;

#[tokio::test]
async fn the_export_ignores_the_proxy_variables() {
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let (proxied_tx, mut proxied) = mpsc::unbounded_channel();
    let held = tokio::spawn(async move {
        let mut conns = Vec::new();
        while let Ok((sock, _)) = proxy.accept().await {
            let _ = proxied_tx.send(());
            conns.push(sock);
        }
    });
    for var in [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
    ] {
        std::env::set_var(var, format!("http://{proxy_addr}"));
    }
    std::env::remove_var("no_proxy");
    std::env::remove_var("NO_PROXY");

    let (tx, mut posted) = mpsc::unbounded_channel();
    let app = Router::new().route(
        "/v1/logs",
        post(move |_body: String| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(());
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let collector = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });

    let events = Arc::new(Events::to(std::io::sink()));
    let cfg = OtlpConfig {
        endpoint: format!("http://{collector}/v1/logs"),
        batch_interval_ms: 20,
        timeout_ms: 2_000,
        ..OtlpConfig::DEFAULT
    };
    let export = tokio::spawn({
        let events = events.clone();
        async move { events.exporting(&cfg, std::future::pending::<()>()).await }
    });
    tokio::task::yield_now().await;

    let fx = Fixture::new("otlp-proxy");
    let mut client = fx.client_cfg(vec![], &[]);
    client.events = events;
    client.tuning.session.handshake_timeout_ms = 1;
    let (a, _b) = mem::duplex();
    assert!(session::establish(Box::new(a), &client, Role::Initiator)
        .await
        .is_err());
    timeout(Duration::from_secs(5), posted.recv())
        .await
        .expect("the event never reached the collector");
    assert!(
        proxied.try_recv().is_err(),
        "the export went through the proxy"
    );
    export.abort();
    held.abort();
}
