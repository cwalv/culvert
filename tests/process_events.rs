//! The culvert binary's events: JSON lines on its stderr, the OTLP export
//! its config file turns on, and a stderr it cannot write to.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use axum::routing::post;
use axum::Router;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::time::timeout;

use culvert::events::SCHEMA;
use culvert::session::{self, Role};
use culvert::transport::ws::WsClientTransport;

mod stack;
use stack::*;

/// The bodies POSTed to a collector on a loopback port.
async fn collector() -> (SocketAddr, mpsc::UnboundedReceiver<Value>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let app = Router::new().route(
        "/v1/logs",
        post(move |body: String| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(serde_json::from_str::<Value>(&body).expect("not JSON"));
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    (addr, rx)
}

/// The records in `body` as (event, the value of attribute `key`).
fn records(body: &Value, key: &str) -> Vec<(String, Option<String>)> {
    body["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let value = r["attributes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|a| a["key"] == key)
                .and_then(|a| a["value"]["stringValue"].as_str())
                .map(String::from);
            (
                r["body"]["stringValue"].as_str().unwrap().to_string(),
                value,
            )
        })
        .collect()
}

/// `fx`'s keys as `--our-key` / `--peer-pub` files for the server or the
/// client.
fn key_args(fx: &Fixture, server: bool) -> Vec<String> {
    let (ours, peer) = if server {
        (&fx.server, &fx.client)
    } else {
        (&fx.client, &fx.server)
    };
    let our_key = fx.path("our.key");
    let peer_pub = fx.path("peer.pub");
    std::fs::write(&our_key, STANDARD.encode(&ours.private)).unwrap();
    std::fs::write(&peer_pub, STANDARD.encode(&peer.public)).unwrap();
    vec![
        "--our-key".into(),
        our_key.display().to_string(),
        "--peer-pub".into(),
        peer_pub.display().to_string(),
    ]
}

fn config(fx: &Fixture, text: &str) -> Vec<String> {
    let path: PathBuf = fx.path("culvert.toml");
    std::fs::write(&path, text).unwrap();
    vec!["--config".into(), path.display().to_string()]
}

fn culvert(args: &[String]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_culvert"));
    cmd.args(args).kill_on_drop(true);
    cmd
}

/// A URL nothing listens on.
async fn nowhere() -> String {
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    format!("http://{}", closed.local_addr().unwrap())
}

fn connect_args(fx: &Fixture, url: &str, cfg: &str) -> Vec<String> {
    let mut args = vec![
        "connect".into(),
        url.into(),
        "--transport".into(),
        "ws".into(),
    ];
    args.extend(key_args(fx, false));
    args.extend(config(fx, cfg));
    args
}

/// A connect whose stderr fails every write still runs its session and
/// exits as it would have: the lost event lines cost nothing.
#[tokio::test]
async fn connect_exits_as_usual_when_stderr_cannot_be_written() {
    let fx = Fixture::new("proc-full");
    let args = connect_args(&fx, &nowhere().await, "[reconnect]\nenabled = false\n");
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let status = timeout(
        BOUND,
        culvert(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::from(full))
            .status(),
    )
    .await
    .expect("connect did not exit")
    .unwrap();
    assert_eq!(status.code(), Some(1), "{status:?}");
}

/// A connect that exits after its one session writes that session's end as
/// a JSON line and exports it before exiting, though the batch interval
/// has not passed.
#[tokio::test]
async fn connect_writes_its_last_event_and_exports_it_before_exiting() {
    let fx = Fixture::new("proc-connect");
    let (collector, mut bodies) = collector().await;
    let cfg = format!(
        "[reconnect]\nenabled = false\n\n[events.otlp]\n\
         endpoint = \"http://{collector}/v1/logs\"\nbatch_interval_ms = 60000\n"
    );
    let args = connect_args(&fx, &nowhere().await, &cfg);
    let out = timeout(BOUND, culvert(&args).output())
        .await
        .expect("connect did not exit")
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    let events: Vec<Value> = stderr
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect();
    assert_eq!(events.len(), 1, "{stderr}");
    let down = &events[0];
    assert_eq!(down["schema"], SCHEMA);
    assert_eq!(down["side"], "client");
    assert_eq!(down["event"], "session_down");
    assert_eq!(down["cause"], "setup_failed");
    let body = bodies.try_recv().expect("nothing reached the collector");
    assert_eq!(
        records(&body, "cause"),
        [("session_down".to_string(), Some("setup_failed".to_string()))]
    );
}

/// A serve writes a session's `session_up` as a JSON line on stderr and
/// exports it to the endpoint in its config file.
#[tokio::test]
async fn serve_writes_and_exports_its_events() {
    let fx = Fixture::new("proc-serve");
    let (collector, mut bodies) = collector().await;
    let free = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = free.local_addr().unwrap();
    drop(free);
    let mut args = vec![
        "serve".into(),
        "--listen".into(),
        addr.to_string(),
        "--base-path".into(),
        "/".into(),
    ];
    args.extend(key_args(&fx, true));
    args.extend(config(
        &fx,
        &format!(
            "[events.otlp]\nendpoint = \"http://{collector}/v1/logs\"\nbatch_interval_ms = 20\n"
        ),
    ));
    let mut serve = culvert(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(serve.stderr.take().unwrap()).lines();

    let client = fx.client_cfg(vec![], &[]);
    let url = format!("http://{addr}");
    let session = timeout(BOUND, async {
        loop {
            if let Ok(t) = WsClientTransport::connect(&url, &client.tuning).await {
                break session::establish(Box::new(t), &client, Role::Initiator).await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("serve never took a session")
    .unwrap();
    let id = session.scope().session().unwrap().to_string();

    let up = timeout(BOUND, async {
        loop {
            let line = stderr.next_line().await.unwrap().expect("serve exited");
            let Ok(event) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            assert_eq!(event["schema"], SCHEMA, "{line}");
            if event["event"] == "session_up" {
                break event;
            }
        }
    })
    .await
    .expect("no session_up line on serve's stderr");
    assert_eq!(up["side"], "server");
    assert_eq!(up["session"], id.as_str());

    let exported = timeout(BOUND, async {
        loop {
            let body = bodies.recv().await.unwrap();
            if let Some(up) = records(&body, "session")
                .into_iter()
                .find(|(event, _)| event == "session_up")
            {
                break up;
            }
        }
    })
    .await
    .expect("serve exported no session_up");
    assert_eq!(exported.1.as_deref(), Some(id.as_str()));
    serve.kill().await.unwrap();
}
