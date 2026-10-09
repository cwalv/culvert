//! HTTP transport: SSE down (`GET /poll`), POST up (`POST /push`), keyed by a
//! per-logical-session id (`?sid=`).
//!
//! This module is only the HTTP *adapter*: it turns one physical `/poll`+`/push`
//! connection into the [`LinkSink`]/[`LinkSource`] halves the reliable layer
//! ([`super::reliable`]) drives, and wires axum's `/poll`/`/push` routes to a
//! [`SessionRegistry`]. All the reliable-delivery and reconnect logic lives in
//! `reliable`; the `sid` stays constant for the life of the logical session, so
//! a dropped SSE stream is re-attached rather than starting over.
//!
//! Wire framing: one reliability [`Segment`](super::reliable::Segment) per SSE
//! `data:` event (base64) going down; going up, raw segments back to back in a
//! POST body, more than one only toward a server whose `/poll` response names
//! [`PUSH_BATCH_HEADER`]. Keepalive `:`
//! comments flow every `transport.sse.keepalive_interval_ms` (under the ~10s
//! egress-proxy silence cutoff).

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::DefaultBodyLimit;
use axum::extract::{Query, State};
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use futures::stream::StreamExt;

use super::reliable::{
    ClientTransport, Dialer, LinkSink, LinkSource, PushResult, Refusal, Segment, SessionGone,
    SessionRegistry,
};
use super::{LinkEnd, Transport, TransportSink, TransportSource};
use crate::config::{ms, Config};

/// The handler-facing per-session transport (survives `/poll` reconnects).
pub use super::reliable::ServerTransport;

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Reliable client transport over HTTP. Wraps the reconnecting reliable client
/// pump; a dropped `/poll` stream reconnects transparently under the covers.
pub struct HttpClientTransport {
    inner: ClientTransport,
    url: Option<String>,
}

impl HttpClientTransport {
    /// Build a reqwest client honoring `https_proxy`/`http_proxy` from the env
    /// and adding the cell CA bundle (`SSL_CERT_FILE`/`CURL_CA_BUNDLE`/
    /// `REQUESTS_CA_BUNDLE`) so the egress proxy's MITM cert validates.
    fn build_client(cfg: &Config) -> Result<reqwest::Client> {
        let mut builder = reqwest::Client::builder().tcp_nodelay(cfg.transport.tcp_nodelay);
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

    pub async fn connect(base_url: &str, cfg: &Config) -> Result<Self> {
        let mut t = Self::over_dialer(Arc::new(HttpDialer::new(base_url, cfg)?), cfg).await?;
        t.url = Some(base_url.to_string());
        Ok(t)
    }

    /// Build a client over an arbitrary [`Dialer`] (the HTTP one, or a test
    /// wrapper around it). Opens the first connection before returning so the
    /// session is registered server-side and the handshake can proceed.
    pub async fn over_dialer(dialer: Arc<dyn Dialer>, cfg: &Config) -> Result<Self> {
        let first = dialer.dial(0).await.context("open initial /poll")?;
        let inner = ClientTransport::spawn(dialer, first, &cfg.reliable);
        Ok(HttpClientTransport { inner, url: None })
    }
}

#[async_trait]
impl Transport for HttpClientTransport {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        self.inner.send(msg).await
    }
    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        self.inner.recv().await
    }
    fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>) {
        Box::new(self.inner).split()
    }
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn remote(&self) -> Option<&str> {
        self.url.as_deref()
    }
}

/// Dials fresh `/poll`+`/push` connections for a fixed `sid`. Public so tests
/// can wrap it (e.g. to inject a mid-stream disconnect) and drive the real
/// reliable client pump over the real HTTP path.
pub struct HttpDialer {
    http: reqwest::Client,
    base: String,
    sid: String,
    setup_timeout: Duration,
    max_message: u32,
    push_retry: Duration,
}

impl HttpDialer {
    /// Build a dialer for `base_url` with a fresh random `sid`. Each `/poll`
    /// must answer within `transport.setup_timeout_ms`.
    pub fn new(base_url: &str, cfg: &Config) -> Result<Self> {
        Ok(HttpDialer {
            http: HttpClientTransport::build_client(cfg)?,
            base: base_url.trim_end_matches('/').to_string(),
            sid: uuid::Uuid::new_v4().to_string(),
            setup_timeout: ms(cfg.transport.setup_timeout_ms),
            max_message: cfg.transport.max_message_bytes,
            push_retry: ms(cfg.transport.sse.push_retry_ms),
        })
    }
}

#[async_trait]
impl Dialer for HttpDialer {
    async fn dial(&self, ack: u64) -> Result<(Box<dyn LinkSink>, Box<dyn LinkSource>)> {
        let poll_url = format!("{}/poll?sid={}&ack={}", self.base, self.sid, ack);
        let push_url = format!("{}/push?sid={}", self.base, self.sid);
        let limit = self.setup_timeout;
        let resp = tokio::time::timeout(limit, self.http.get(&poll_url).send())
            .await
            .map_err(|_| anyhow!("GET /poll timed out after {limit:?}"))?
            .context("GET /poll")?;
        if resp.status() == StatusCode::GONE {
            return Err(SessionGone.into());
        }
        let resp = resp.error_for_status().context("/poll status")?;
        let batch = resp
            .headers()
            .get(PUSH_BATCH_HEADER)
            .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
            .map(|batch| batch.min(self.max_message as usize));
        let source = SseSource::new(resp.bytes_stream().boxed(), self.max_message);
        let sink = PushSink {
            http: self.http.clone(),
            push_url,
            retry: self.push_retry,
            batch,
        };
        Ok((Box::new(sink), Box::new(source)))
    }
}

/// Set on a `/poll` response by a server that takes several segments back
/// to back in one `/push` body: the most bytes it takes in one.
pub const PUSH_BATCH_HEADER: &str = "culvert-push-batch";

/// Outbound half: one `POST /push` per body.
struct PushSink {
    http: reqwest::Client,
    push_url: String,
    retry: Duration,
    batch: Option<usize>,
}

impl PushSink {
    /// Posts `body`, again after `retry` while the server answers `503` (its
    /// inbound queue for the session is full: backpressure, not a dead
    /// link). `false` when a hop refuses it as too large.
    async fn post(&self, body: Bytes) -> Result<bool> {
        loop {
            let resp = self
                .http
                .post(&self.push_url)
                .body(body.clone())
                .send()
                .await
                .context("POST /push")?;
            match resp.status() {
                StatusCode::SERVICE_UNAVAILABLE => tokio::time::sleep(self.retry).await,
                StatusCode::PAYLOAD_TOO_LARGE => return Ok(false),
                _ => {
                    resp.error_for_status().context("/push status")?;
                    return Ok(true);
                }
            }
        }
    }
}

#[async_trait]
impl LinkSink for PushSink {
    fn batch_bytes(&self) -> Option<usize> {
        self.batch
    }

    /// A batch a hop refuses as too large goes again one segment per body,
    /// as does everything after it on this link.
    async fn send(&mut self, body: Vec<u8>) -> Result<()> {
        let body = Bytes::from(body);
        if self.post(body.clone()).await? {
            return Ok(());
        }
        if self.batch.take().is_none() {
            bail!("/push refused a single segment as too large (413)");
        }
        let mut rest = body.clone();
        while !rest.is_empty() {
            let (_, more) = Segment::take(&rest)?;
            let segment = rest.split_to(rest.len() - more.len());
            if !self.post(segment).await? {
                bail!("/push refused a single segment as too large (413)");
            }
        }
        Ok(())
    }
}

/// The longest SSE event that carries one segment of `max_message` bytes:
/// its base64 `data: ` line.
fn max_event_bytes(max_message: u32) -> usize {
    let encoded = base64::encoded_len(max_message as usize, true).unwrap_or(usize::MAX);
    b"data: \n".len().saturating_add(encoded)
}

/// Inbound half: parse SSE `data:` events off the held `/poll` stream, yielding
/// one decoded (base64) segment per event.
struct SseSource {
    body: futures::stream::BoxStream<'static, reqwest::Result<Bytes>>,
    /// The start of an event whose separator has not arrived, all searched.
    buf: Vec<u8>,
    /// Held before the peer is authenticated too, so it bounds `buf`.
    max_event: usize,
    pending: VecDeque<Vec<u8>>,
}

impl SseSource {
    fn new(
        body: futures::stream::BoxStream<'static, reqwest::Result<Bytes>>,
        max_message: u32,
    ) -> Self {
        SseSource {
            body,
            buf: Vec::new(),
            max_event: max_event_bytes(max_message),
            pending: VecDeque::new(),
        }
    }

    /// Queue every event `chunk` completes; fails on an event over `max_event`.
    fn take(&mut self, chunk: &[u8]) -> Result<(), LinkEnd> {
        // A separator may straddle the previous chunk and this one.
        let mut from = self.buf.len().saturating_sub(1);
        self.buf.extend_from_slice(chunk);
        let mut start = 0;
        while let Some(i) = find_sep(&self.buf[from..]) {
            let end = from + i;
            if end - start > self.max_event {
                return Err(LinkEnd::Oversized);
            }
            if let Some(seg) = parse_sse_data(&self.buf[start..end]) {
                self.pending.push_back(seg);
            }
            start = end + 2;
            from = start;
        }
        self.buf.drain(..start);
        if self.buf.len() > self.max_event {
            return Err(LinkEnd::Oversized);
        }
        Ok(())
    }
}

#[async_trait]
impl LinkSource for SseSource {
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, LinkEnd> {
        loop {
            if let Some(seg) = self.pending.pop_front() {
                return Ok(Some(seg));
            }
            let Some(Ok(chunk)) = self.body.next().await else {
                return Ok(None);
            };
            self.take(&chunk)?;
        }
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

/// Build a router exposing `/poll` + `/push`; each new `sid` spawns `handler`
/// with a [`ServerTransport`] that survives `/poll` reconnects.
pub fn transport_router<F, Fut>(cfg: &Config, handler: F) -> Router
where
    F: Fn(ServerTransport) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let state = PollState {
        registry: SessionRegistry::new(
            cfg.reliable.clone(),
            cfg.transport.sse.max_unauthenticated_sessions,
            handler,
        ),
        keepalive_interval_ms: cfg.transport.sse.keepalive_interval_ms,
        max_push: cfg.transport.max_message_bytes,
    };
    let max_push = cfg.transport.max_message_bytes as usize;
    Router::new()
        .route("/poll", get(poll))
        .route("/push", post(push).layer(DefaultBodyLimit::max(max_push)))
        .with_state(Arc::new(state))
}

struct PollState {
    registry: Arc<SessionRegistry>,
    keepalive_interval_ms: u64,
    max_push: u32,
}

#[derive(serde::Deserialize)]
struct PollQuery {
    sid: String,
    #[serde(default)]
    ack: u64,
}

#[derive(serde::Deserialize)]
struct SidQuery {
    sid: String,
}

async fn poll(
    State(state): State<Arc<PollState>>,
    Query(q): Query<PollQuery>,
    headers: HeaderMap,
    extensions: Extensions,
) -> Result<impl IntoResponse, StatusCode> {
    let remote = super::remote_of(&headers, &extensions);
    let attachment = state
        .registry
        .attach(&q.sid, q.ack, remote)
        .map_err(|r| match r {
            Refusal::Gone => StatusCode::GONE,
            Refusal::Busy => StatusCode::SERVICE_UNAVAILABLE,
        })?;
    let guard = attachment.guard; // dropped when the SSE stream is dropped
    let stream = tokio_stream::wrappers::ReceiverStream::new(attachment.sink_rx).map(move |seg| {
        // Hold the detach guard alive for the life of the stream.
        let _ = &guard;
        Ok::<_, Infallible>(Event::default().data(BASE64.encode(&seg)))
    });
    let sse = Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(ms(state.keepalive_interval_ms))
            .text("ka"),
    );
    Ok(([(PUSH_BATCH_HEADER, state.max_push.to_string())], sse))
}

async fn push(
    State(state): State<Arc<PollState>>,
    Query(q): Query<SidQuery>,
    body: Bytes,
) -> StatusCode {
    match state.registry.push(&q.sid, body.to_vec()) {
        PushResult::Ok => StatusCode::OK,
        // Full: the client should retry this idempotent (seq-tagged) POST.
        PushResult::Full => StatusCode::SERVICE_UNAVAILABLE,
        PushResult::Gone => StatusCode::GONE,
        PushResult::NotFound => StatusCode::NOT_FOUND,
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
        let router = transport_router(&Config::DEFAULT, move |t| {
            let server_priv = server_priv.clone();
            let client_pub = client_pub.clone();
            async move {
                let mut chan =
                    SecureChannel::responder(Box::new(t), &server_priv, &client_pub, &[])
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
        let client_t = HttpClientTransport::connect(&base, &Config::DEFAULT)
            .await
            .unwrap();
        let mut chan = SecureChannel::initiator(
            Box::new(client_t),
            &client_kp.private,
            &server_kp.public,
            &[],
        )
        .await
        .expect("initiator handshake");

        chan.send(b"hi over http").await.unwrap();
        let reply = chan.recv().await.unwrap().unwrap();
        assert_eq!(reply, b"echo:hi over http");
    }

    const LIMIT: u32 = crate::config::TransportConfig::DEFAULT.max_message_bytes;

    /// A source over `chunks`, counting the bytes it has pulled.
    fn counted(
        chunks: impl Iterator<Item = Vec<u8>> + Send + 'static,
    ) -> (SseSource, Arc<std::sync::atomic::AtomicUsize>) {
        let pulled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = pulled.clone();
        let body = futures::stream::iter(chunks.map(move |c| {
            count.fetch_add(c.len(), std::sync::atomic::Ordering::Relaxed);
            Ok(Bytes::from(c))
        }));
        (SseSource::new(body.boxed(), LIMIT), pulled)
    }

    fn event(segment: &[u8]) -> Vec<u8> {
        format!("data: {}\n\n", BASE64.encode(segment)).into_bytes()
    }

    /// A stream with no event separator fails the link once it passes one
    /// event's worth, having pulled no more than one chunk beyond it.
    #[tokio::test]
    async fn an_event_without_a_separator_fails_the_link_at_the_limit() {
        const CHUNK: usize = 4096;
        let max_event = max_event_bytes(LIMIT);
        let chunks = std::iter::repeat_n(vec![b'A'; CHUNK], 4 * max_event / CHUNK);
        let (mut source, pulled) = counted(chunks);
        assert_eq!(source.recv().await, Err(LinkEnd::Oversized));
        let pulled = pulled.load(std::sync::atomic::Ordering::Relaxed);
        assert!(pulled <= max_event + CHUNK, "pulled {pulled} bytes");
        assert!(source.buf.len() <= max_event + CHUNK);
    }

    /// One complete event over the limit fails the link too (base64 pads to
    /// 3 bytes, so the first segment length over it is 3 more).
    #[tokio::test]
    async fn a_whole_event_over_the_limit_fails_the_link() {
        let (mut source, _) = counted(std::iter::once(event(&vec![7; LIMIT as usize + 3])));
        assert!(matches!(source.recv().await, Err(LinkEnd::Oversized)));
    }

    /// Events of the largest segment, split anywhere, still arrive whole.
    #[tokio::test]
    async fn events_at_the_limit_pass_however_they_are_split() {
        let segment: Vec<u8> = (0..LIMIT).map(|i| (i % 251) as u8).collect();
        let mut wire = b": ka\n\n".to_vec();
        for _ in 0..3 {
            wire.extend(event(&segment));
        }
        for split in [1, 2, 4097, wire.len()] {
            let chunks: Vec<Vec<u8>> = wire.chunks(split).map(<[u8]>::to_vec).collect();
            let (mut source, _) = counted(chunks.into_iter());
            for _ in 0..3 {
                let got = source.recv().await;
                assert!(got.as_ref() == Ok(&Some(segment.clone())), "split {split}");
            }
            assert_eq!(source.recv().await, Ok(None));
        }
    }

    /// A `/poll` answered with bytes and no separator ends the client
    /// transport with why, before any handshake.
    #[tokio::test]
    async fn a_server_streaming_without_separators_ends_the_transport() {
        let router = Router::new().route(
            "/poll",
            get(|| async {
                let endless = futures::stream::repeat_with(|| {
                    Ok::<_, Infallible>(Bytes::from_static(&[b'A'; 8192]))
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
        let ended = tokio::time::timeout(Duration::from_secs(10), async {
            let mut t = HttpClientTransport::connect(&format!("http://{addr}"), &Config::DEFAULT)
                .await
                .unwrap();
            t.recv().await
        })
        .await
        .expect("the transport outlived an endless event");
        let err = ended.expect_err("an endless event ended cleanly");
        assert_eq!(
            err.downcast_ref::<LinkEnd>(),
            Some(&LinkEnd::Oversized),
            "{err:#}"
        );
        server.abort();
    }

    /// One `/push` the test server answered.
    struct Pushed {
        at: tokio::time::Instant,
        body: Bytes,
        status: StatusCode,
    }

    impl Pushed {
        fn segments(&self) -> usize {
            let mut rest = &self.body[..];
            let mut n = 0;
            while !rest.is_empty() {
                rest = Segment::take(rest).unwrap().1;
                n += 1;
            }
            n
        }
    }

    /// A server that holds `/poll` open, sending nothing, with `batch` as
    /// its batch header, and answers the `n`th `/push` after `delay` with
    /// `answer(n, body)`, recording each one.
    async fn recording_server(
        batch: Option<usize>,
        delay: Duration,
        answer: impl Fn(usize, &Bytes) -> StatusCode + Clone + Send + Sync + 'static,
    ) -> (String, tokio::sync::mpsc::UnboundedReceiver<Pushed>) {
        use axum::http::HeaderValue;
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let pushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let router = Router::new()
            .route(
                "/poll",
                get(move || async move {
                    let held = futures::stream::pending::<Result<Bytes, Infallible>>();
                    let mut resp = axum::body::Body::from_stream(held).into_response();
                    if let Some(batch) = batch {
                        resp.headers_mut()
                            .insert(PUSH_BATCH_HEADER, HeaderValue::from(batch));
                    }
                    resp
                }),
            )
            .route(
                "/push",
                post(move |body: Bytes| {
                    let (tx, answer) = (tx.clone(), answer.clone());
                    let n = pushes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    async move {
                        let at = tokio::time::Instant::now();
                        tokio::time::sleep(delay).await;
                        let status = answer(n, &body);
                        let _ = tx.send(Pushed { at, body, status });
                        status
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (format!("http://{addr}"), rx)
    }

    /// Counts the links the client pump opens.
    struct Counting {
        inner: HttpDialer,
        dials: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl Dialer for Counting {
        async fn dial(&self, ack: u64) -> Result<(Box<dyn LinkSink>, Box<dyn LinkSource>)> {
            self.dials
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.dial(ack).await
        }
    }

    /// A client of `cfg` toward `url`, and how many links it has opened.
    async fn counted_client(
        url: &str,
        cfg: &Config,
    ) -> (HttpClientTransport, Arc<std::sync::atomic::AtomicUsize>) {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dialer = Counting {
            inner: HttpDialer::new(url, cfg).unwrap(),
            dials: dials.clone(),
        };
        let t = HttpClientTransport::over_dialer(Arc::new(dialer), cfg)
            .await
            .unwrap();
        (t, dials)
    }

    /// Posts `n` messages of `size` and returns every `/push` until the
    /// server has taken all of them.
    async fn pushes_for(
        batch: Option<usize>,
        n: usize,
        size: usize,
        cfg: &Config,
        answer: impl Fn(usize, &Bytes) -> StatusCode + Clone + Send + Sync + 'static,
    ) -> (Vec<Pushed>, usize) {
        let (url, mut pushed) = recording_server(batch, Duration::from_millis(20), answer).await;
        let (mut t, dials) = counted_client(&url, cfg).await;
        for _ in 0..n {
            t.send(vec![1; size]).await.unwrap();
        }
        let taken = |got: &[Pushed]| {
            got.iter()
                .filter(|p| p.status == StatusCode::OK)
                .map(Pushed::segments)
                .sum::<usize>()
        };
        let mut got: Vec<Pushed> = vec![];
        tokio::time::timeout(Duration::from_secs(10), async {
            while taken(&got) < n {
                got.push(pushed.recv().await.unwrap());
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the segments never all arrived: {} pushes", got.len()));
        (got, dials.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Posts `n` messages and returns the segments each body carried.
    async fn bodies_for(batch: Option<usize>, n: usize) -> Vec<usize> {
        let (pushes, _) = pushes_for(batch, n, 1024, &Config::DEFAULT, |_, _| StatusCode::OK).await;
        pushes.iter().map(Pushed::segments).collect()
    }

    /// A server that does not say it takes batches (every build before
    /// them) is posted exactly one segment per body.
    #[tokio::test]
    async fn a_server_without_the_batch_header_gets_one_segment_per_post() {
        let bodies = bodies_for(None, 40).await;
        assert!(bodies.iter().all(|&n| n == 1), "{bodies:?}");
    }

    /// A batch smaller than one segment, from a server or a hop, still
    /// moves everything, one segment per body.
    #[tokio::test]
    async fn a_batch_under_one_segment_posts_them_one_by_one() {
        let bodies = bodies_for(Some(0), 10).await;
        assert!(bodies.iter().all(|&n| n == 1), "{bodies:?}");
    }

    /// A server that takes batches gets what queued behind a slow post in
    /// one body, within the size it named.
    #[tokio::test]
    async fn a_server_with_the_batch_header_gets_queued_segments_together() {
        let segment = Segment::Data {
            seq: 1,
            ack: 0,
            payload: vec![1; 1024],
        };
        let batch = 4 * segment.encode().len();
        let bodies = bodies_for(Some(batch), 40).await;
        assert!(bodies.iter().any(|&n| n > 1), "{bodies:?}");
        assert!(bodies.iter().all(|&n| n <= 4), "{bodies:?}");
    }

    /// The real server names its `/push` limit, and the client batches up
    /// to the smaller of that and its own.
    #[tokio::test]
    async fn the_batch_is_the_smaller_of_both_limits() {
        let router = transport_router(&Config::DEFAULT, |_t| async {});
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let url = format!("http://{addr}");
        let ours = Config::DEFAULT;
        let (sink, _source) = HttpDialer::new(&url, &ours).unwrap().dial(0).await.unwrap();
        assert_eq!(sink.batch_bytes(), Some(LIMIT as usize));
        let mut small = Config::default();
        small.transport.max_message_bytes = LIMIT / 2;
        let (sink, _source) = HttpDialer::new(&url, &small)
            .unwrap()
            .dial(0)
            .await
            .unwrap();
        assert_eq!(sink.batch_bytes(), Some(LIMIT as usize / 2));
    }

    /// A `/push` the server refuses as full (`503`) goes again on the same
    /// link, the same bytes, `transport.sse.push_retry_ms` apart.
    #[tokio::test]
    async fn a_push_refused_as_full_is_posted_again_on_the_same_link() {
        const FULL: usize = 3;
        let mut cfg = Config::default();
        cfg.transport.sse.push_retry_ms = 50;
        let (pushes, dials) = pushes_for(None, 1, 1024, &cfg, |n, _| {
            if n < FULL {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::OK
            }
        })
        .await;
        assert_eq!(dials, 1, "the link was redialed");
        assert_eq!(pushes.len(), FULL + 1);
        assert!(pushes.iter().all(|p| p.body == pushes[0].body));
        let retry = ms(cfg.transport.sse.push_retry_ms);
        for pair in pushes.windows(2) {
            let gap = pair[1].at - pair[0].at;
            assert!(gap >= retry, "posted again after {gap:?}");
        }
    }

    /// A batch a hop refuses as too large (`413`) goes again one segment per
    /// body on the same link, and so does everything after it.
    #[tokio::test]
    async fn a_batch_a_hop_refuses_goes_one_segment_per_body() {
        let one = Segment::Data {
            seq: 1,
            ack: 0,
            payload: vec![1; 1024],
        }
        .encode()
        .len();
        let (pushes, dials) = pushes_for(
            Some(LIMIT as usize),
            40,
            1024,
            &Config::DEFAULT,
            move |_, body| {
                if body.len() > one {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::OK
                }
            },
        )
        .await;
        assert_eq!(dials, 1, "the link was redialed");
        let refused: Vec<usize> = pushes
            .iter()
            .filter(|p| p.status == StatusCode::PAYLOAD_TOO_LARGE)
            .map(Pushed::segments)
            .collect();
        assert!(refused.len() == 1 && refused[0] > 1, "{refused:?}");
        assert!(pushes
            .iter()
            .filter(|p| p.status == StatusCode::OK)
            .all(|p| p.segments() == 1));
    }

    /// The client's cap on one sse event follows its own
    /// `transport.max_message_bytes`, not the default.
    #[tokio::test]
    async fn the_sse_event_cap_follows_max_message_bytes() {
        let mut small = Config::default();
        small.transport.max_message_bytes = LIMIT * 3 / 4;
        let wire = event(&vec![7; LIMIT as usize * 7 / 8]);
        assert!(wire.len() > max_event_bytes(small.transport.max_message_bytes));
        assert!(wire.len() < max_event_bytes(LIMIT));
        let router = Router::new().route(
            "/poll",
            get(move || {
                let wire = Bytes::from(wire.clone());
                async move {
                    let held = futures::stream::once(async move { Ok::<_, Infallible>(wire) })
                        .chain(futures::stream::pending());
                    axum::body::Body::from_stream(held)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let ended = tokio::time::timeout(Duration::from_secs(10), async {
            let mut t = HttpClientTransport::connect(&format!("http://{addr}"), &small)
                .await
                .unwrap();
            t.recv().await
        })
        .await
        .expect("an event over the configured cap was taken");
        let err = ended.expect_err("an event over the cap ended cleanly");
        assert_eq!(err.downcast_ref::<LinkEnd>(), Some(&LinkEnd::Oversized));
        server.abort();
    }
}
