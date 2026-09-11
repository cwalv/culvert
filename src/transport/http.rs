//! HTTP transport: SSE down (`GET /poll`), POST up (`POST /push`).
//!
//! Both halves are keyed by a per-connection session id (`?sid=`). The client
//! opens the held SSE stream, then POSTs each outbound Noise message; the server
//! pushes each outbound message down the SSE stream as a base64 `data:` event.
//! Keepalive `:` comments flow every 8s (under the ~10s egress-proxy silence
//! cutoff) so the held GET is never torn down for silence.
//!
//! Message framing: one Noise message per SSE `data:` event (base64) going down,
//! one raw POST body going up.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use futures::stream::{Stream, StreamExt};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use super::Transport;

const CHAN_CAP: usize = 64;
const KEEPALIVE_SECS: u64 = 8;

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

pub struct HttpClientTransport {
    http: reqwest::Client,
    push_url: String,
    rx: mpsc::Receiver<Vec<u8>>,
    reader: tokio::task::JoinHandle<()>,
}

impl HttpClientTransport {
    /// Build a reqwest client honoring `https_proxy`/`http_proxy` from the env
    /// and adding the cell CA bundle (`SSL_CERT_FILE`/`CURL_CA_BUNDLE`/
    /// `REQUESTS_CA_BUNDLE`) so the egress proxy's MITM cert validates.
    fn build_client() -> Result<reqwest::Client> {
        let mut builder = reqwest::Client::builder();
        for var in ["SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"] {
            if let Ok(path) = std::env::var(var) {
                if let Ok(pem) = std::fs::read(&path) {
                    for cert in reqwest::Certificate::from_pem_bundle(&pem).unwrap_or_default() {
                        builder = builder.add_root_certificate(cert);
                    }
                }
                break;
            }
        }
        builder.build().context("build reqwest client")
    }

    pub async fn connect(base_url: &str) -> Result<Self> {
        let http = Self::build_client()?;
        let sid = uuid::Uuid::new_v4().to_string();
        let base = base_url.trim_end_matches('/');
        let poll_url = format!("{base}/poll?sid={sid}");
        let push_url = format!("{base}/push?sid={sid}");

        // Open the held SSE stream; the response headers arrive once the server
        // has registered the session, so it is safe to POST after this returns.
        let resp = http
            .get(&poll_url)
            .send()
            .await
            .context("open /poll")?
            .error_for_status()
            .context("/poll status")?;

        let (tx, rx) = mpsc::channel::<Vec<u8>>(CHAN_CAP);
        let mut body = resp.bytes_stream();
        let reader = tokio::spawn(async move {
            let mut buf: Vec<u8> = Vec::new();
            while let Some(chunk) = body.next().await {
                let Ok(chunk) = chunk else { break };
                buf.extend_from_slice(&chunk);
                while let Some(idx) = find_sep(&buf) {
                    let block: Vec<u8> = buf.drain(..idx + 2).collect();
                    if let Some(msg) = parse_sse_data(&block[..idx]) {
                        if tx.send(msg).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });

        Ok(Self {
            http,
            push_url,
            rx,
            reader,
        })
    }
}

impl Drop for HttpClientTransport {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

#[async_trait]
impl Transport for HttpClientTransport {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        self.http
            .post(&self.push_url)
            .body(msg)
            .send()
            .await
            .context("POST /push")?
            .error_for_status()
            .context("/push status")?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.rx.recv().await)
    }
}

/// Find the first SSE record separator (`\n\n`).
fn find_sep(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\n\n")
}

/// Extract and base64-decode the `data:` line of one SSE event block. Comment
/// (keepalive) blocks and non-data events yield `None`.
fn parse_sse_data(block: &[u8]) -> Option<Vec<u8>> {
    for line in block.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"data:") {
            let rest = rest.strip_prefix(b" ").unwrap_or(rest);
            return BASE64.decode(rest).ok();
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type Handler = dyn Fn(ServerTransport) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync;

#[derive(Clone)]
struct ServerState {
    sessions: Arc<Mutex<HashMap<String, mpsc::Sender<Vec<u8>>>>>,
    handler: Arc<Handler>,
}

/// Server-side view of one session: send pushes down the client's SSE stream,
/// recv reads messages the client POSTed up.
pub struct ServerTransport {
    to_client: mpsc::Sender<Vec<u8>>,
    from_client: mpsc::Receiver<Vec<u8>>,
}

#[async_trait]
impl Transport for ServerTransport {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        self.to_client
            .send(msg)
            .await
            .map_err(|_| anyhow!("client SSE stream closed"))
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.from_client.recv().await)
    }
}

/// Build a router exposing `/poll` + `/push`; each new session id spawns
/// `handler` with a `ServerTransport` for that session.
pub fn transport_router<F, Fut>(handler: F) -> Router
where
    F: Fn(ServerTransport) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let state = ServerState {
        sessions: Arc::new(Mutex::new(HashMap::new())),
        handler: Arc::new(move |t| Box::pin(handler(t)) as Pin<Box<dyn Future<Output = ()> + Send>>),
    };
    Router::new()
        .route("/poll", get(poll))
        .route("/push", post(push))
        .with_state(state)
}

#[derive(serde::Deserialize)]
struct SidQuery {
    sid: String,
}

async fn poll(
    State(state): State<ServerState>,
    Query(q): Query<SidQuery>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let (to_client_tx, to_client_rx) = mpsc::channel::<Vec<u8>>(CHAN_CAP);
    let (from_client_tx, from_client_rx) = mpsc::channel::<Vec<u8>>(CHAN_CAP);

    state
        .sessions
        .lock()
        .unwrap()
        .insert(q.sid.clone(), from_client_tx);

    let transport = ServerTransport {
        to_client: to_client_tx,
        from_client: from_client_rx,
    };
    let handler = state.handler.clone();
    let sessions = state.sessions.clone();
    let sid = q.sid.clone();
    tokio::spawn(async move {
        (handler)(transport).await;
        sessions.lock().unwrap().remove(&sid);
    });

    let stream = ReceiverStream::new(to_client_rx)
        .map(|msg| Ok(Event::default().data(BASE64.encode(&msg))));
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(KEEPALIVE_SECS))
            .text("ka"),
    )
}

async fn push(
    State(state): State<ServerState>,
    Query(q): Query<SidQuery>,
    body: Bytes,
) -> StatusCode {
    let tx = state.sessions.lock().unwrap().get(&q.sid).cloned();
    match tx {
        Some(tx) => match tx.send(body.to_vec()).await {
            Ok(()) => StatusCode::OK,
            Err(_) => StatusCode::GONE,
        },
        None => StatusCode::NOT_FOUND,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;
    use crate::secure::SecureChannel;

    #[tokio::test]
    async fn noise_handshake_and_echo_over_http() {
        let server_kp = keys::generate().unwrap();
        let client_kp = keys::generate().unwrap();
        let server_priv = server_kp.private.clone();
        let client_pub = client_kp.public.clone();

        // Server: run the Noise responder, then echo one message with a prefix.
        let router = transport_router(move |t| {
            let server_priv = server_priv.clone();
            let client_pub = client_pub.clone();
            async move {
                let mut chan = SecureChannel::responder(Box::new(t), &server_priv, &client_pub)
                    .await
                    .expect("responder handshake");
                if let Some(msg) = chan.recv().await.unwrap() {
                    let mut reply = b"echo:".to_vec();
                    reply.extend_from_slice(&msg);
                    chan.send(&reply).await.unwrap();
                }
            }
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let base = format!("http://{addr}");
        let client_t = HttpClientTransport::connect(&base).await.unwrap();
        let mut chan =
            SecureChannel::initiator(Box::new(client_t), &client_kp.private, &server_kp.public)
                .await
                .expect("initiator handshake");

        chan.send(b"hi over http").await.unwrap();
        let reply = chan.recv().await.unwrap().unwrap();
        assert_eq!(reply, b"echo:hi over http");
    }
}
