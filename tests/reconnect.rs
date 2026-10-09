//! Reconnect / resume across a transport drop.
//!
//! These drive the *real* reliable client pump ([`ClientTransport`]) and server
//! [`SessionRegistry`] — the same code the HTTP transport uses — over an
//! in-memory link whose current connection can be **severed** on command. That
//! mimics an SSE `/poll` stream dropping mid-session (a network blip or the
//! proxy's premature 200): the `sid` stays constant, the client re-dials, and
//! the server re-attaches and replays. The layers above (Noise, mux) are
//! oblivious, so the byte stream must survive intact, in order, and de-duplicated.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Result};
use async_trait::async_trait;

use culvert::config::{Config, MuxConfig, ReliableConfig, SseConfig};
use culvert::keys;
use culvert::mux::{Mux, Peer};
use culvert::secure::SecureChannel;
use culvert::transport::http::{transport_router, HttpClientTransport, HttpDialer};
use culvert::transport::reliable::{
    ClientTransport, Dialer, LinkSink, LinkSource, PushResult, ServerTransport, SessionGone,
    SessionRegistry,
};
use culvert::transport::{LinkEnd, Transport};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};

const TEST_TIMEOUT: Duration = Duration::from_secs(20);

/// The mux of a session over sse.
fn sse_mux() -> MuxConfig {
    Config::DEFAULT.mux_for("sse")
}

const MAX_UNAUTHENTICATED: u32 = SseConfig::DEFAULT.max_unauthenticated_sessions;

// ---------------------------------------------------------------------------
// In-memory severable link, wired to the real SessionRegistry
// ---------------------------------------------------------------------------

/// Per-connection control: lets the test cut the current connection.
struct ConnCtl {
    severed: AtomicBool,
    notify: Notify,
}

/// A dialer that "connects" to an in-process [`SessionRegistry`] by attaching a
/// fresh sink and pushing bodies — exactly the two operations the HTTP `/poll`
/// and `/push` handlers perform. The current connection can be severed.
#[derive(Clone)]
struct MemDialer {
    registry: Arc<SessionRegistry>,
    sid: String,
    current: Arc<Mutex<Option<Arc<ConnCtl>>>>,
}

impl MemDialer {
    fn new(registry: Arc<SessionRegistry>, sid: &str) -> Self {
        MemDialer {
            registry,
            sid: sid.to_string(),
            current: Arc::new(Mutex::new(None)),
        }
    }

    /// Cut the currently-open connection: recv returns EOF, sends fail. The
    /// pump will re-dial with its last-delivered ack.
    fn sever(&self) {
        if let Some(ctl) = self.current.lock().unwrap().clone() {
            ctl.severed.store(true, Ordering::SeqCst);
            ctl.notify.notify_waiters();
        }
    }
}

#[async_trait]
impl Dialer for MemDialer {
    async fn dial(&self, ack: u64) -> Result<(Box<dyn LinkSink>, Box<dyn LinkSource>)> {
        let attachment = self
            .registry
            .attach(&self.sid, ack, None)
            .map_err(|_| SessionGone)?;
        let ctl = Arc::new(ConnCtl {
            severed: AtomicBool::new(false),
            notify: Notify::new(),
        });
        *self.current.lock().unwrap() = Some(ctl.clone());
        let sink = MemSink {
            registry: self.registry.clone(),
            sid: self.sid.clone(),
            ctl: ctl.clone(),
        };
        let source = MemSource {
            rx: attachment.sink_rx,
            ctl,
            _guard: attachment.guard,
        };
        Ok((Box::new(sink), Box::new(source)))
    }
}

struct MemSink {
    registry: Arc<SessionRegistry>,
    sid: String,
    ctl: Arc<ConnCtl>,
}

#[async_trait]
impl LinkSink for MemSink {
    async fn send(&mut self, body: Vec<u8>) -> Result<()> {
        if self.ctl.severed.load(Ordering::SeqCst) {
            bail!("connection severed");
        }
        match self.registry.push(&self.sid, body) {
            PushResult::Ok => Ok(()),
            _ => bail!("push failed"),
        }
    }
}

struct MemSource {
    rx: mpsc::Receiver<Vec<u8>>,
    ctl: Arc<ConnCtl>,
    /// Dropped on reconnect, which fires the server-side detach.
    _guard: culvert::transport::reliable::DetachGuard,
}

#[async_trait]
impl LinkSource for MemSource {
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, LinkEnd> {
        if self.ctl.severed.load(Ordering::SeqCst) {
            return Ok(None);
        }
        tokio::select! {
            biased;
            _ = self.ctl.notify.notified() => Ok(None),
            v = self.rx.recv() => Ok(v),
        }
    }
}

async fn client_over(dialer: MemDialer) -> ClientTransport {
    let first = dialer.dial(0).await.expect("initial dial");
    ClientTransport::spawn(Arc::new(dialer), first, &ReliableConfig::DEFAULT)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// A stream of request/reply messages over the secure channel survives a
/// mid-session disconnect, arriving in order with no duplicates.
async fn secure_stream_survives_reconnect() {
    let server_kp = keys::generate().unwrap();
    let client_kp = keys::generate().unwrap();
    let server_priv = server_kp.private.clone();
    let client_pub = client_kp.public.clone();

    // Server session: Noise responder that echoes each message with a counter
    // prefix so duplicates or reordering would be detectable.
    let registry = SessionRegistry::new(
        ReliableConfig::DEFAULT,
        MAX_UNAUTHENTICATED,
        move |t: ServerTransport| {
            let server_priv = server_priv.clone();
            let client_pub = client_pub.clone();
            async move {
                let mut chan =
                    SecureChannel::responder(Box::new(t), &server_priv, &client_pub, &[])
                        .await
                        .expect("responder handshake");
                while let Ok(Some(msg)) = chan.recv().await {
                    let mut reply = b"echo:".to_vec();
                    reply.extend_from_slice(&msg);
                    if chan.send(&reply).await.is_err() {
                        break;
                    }
                }
            }
        },
    );

    let dialer = MemDialer::new(registry, "sess-secure");
    let severer = dialer.clone();
    let client_t = client_over(dialer).await;
    let mut chan = SecureChannel::initiator(
        Box::new(client_t),
        &client_kp.private,
        &server_kp.public,
        &[],
    )
    .await
    .expect("initiator handshake");

    // Sever the link a couple of times while the exchange is in flight.
    let severs = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        severer.sever();
        tokio::time::sleep(Duration::from_millis(25)).await;
        severer.sever();
    });

    const N: usize = 40;
    for i in 0..N {
        let msg = format!("msg-{i}");
        chan.send(msg.as_bytes()).await.expect("send survives drop");
        let reply = chan.recv().await.expect("recv ok").expect("reply present");
        assert_eq!(reply, format!("echo:{msg}").into_bytes(), "message {i}");
        tokio::time::sleep(Duration::from_millis(3)).await;
    }

    // Dedup: after the last expected reply, no stray/duplicate message arrives.
    let stray = tokio::time::timeout(Duration::from_millis(200), chan.recv()).await;
    assert!(
        stray.is_err(),
        "no duplicate/extra message should be delivered"
    );

    severs.await.unwrap();
}

#[tokio::test]
async fn secure_channel_stream_survives_reconnect() {
    tokio::time::timeout(TEST_TIMEOUT, secure_stream_survives_reconnect())
        .await
        .expect("test timed out");
}

/// A bulk byte transfer over a mux stream (larger than the credit window, so it
/// spans many frames and credit round-trips) survives a disconnect mid-transfer
/// with the byte stream intact and in order.
async fn mux_byte_stream_survives_reconnect() {
    let server_kp = keys::generate().unwrap();
    let client_kp = keys::generate().unwrap();
    let server_priv = server_kp.private.clone();
    let client_pub = client_kp.public.clone();

    // Server: Noise responder + mux; echo every accepted stream.
    let registry = SessionRegistry::new(
        ReliableConfig::DEFAULT,
        MAX_UNAUTHENTICATED,
        move |t: ServerTransport| {
            let server_priv = server_priv.clone();
            let client_pub = client_pub.clone();
            async move {
                let chan = SecureChannel::responder(Box::new(t), &server_priv, &client_pub, &[])
                    .await
                    .expect("responder handshake");
                let mux = Arc::new(Mux::start(chan, false, sse_mux(), Peer::like(&sse_mux())));
                while let Some((_dial, stream)) = mux.accept().await {
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(stream);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                }
            }
        },
    );

    let dialer = MemDialer::new(registry, "sess-mux");
    let severer = dialer.clone();
    let client_t = client_over(dialer).await;
    let chan = SecureChannel::initiator(
        Box::new(client_t),
        &client_kp.private,
        &server_kp.public,
        &[],
    )
    .await
    .expect("initiator handshake");
    let mux = Arc::new(Mux::start(chan, true, sse_mux(), Peer::like(&sse_mux())));

    let payload: Vec<u8> = (0..(sse_mux().receive_window_bytes as usize * 3 + 777))
        .map(|i| (i % 251) as u8)
        .collect();
    let payload_for_writer = payload.clone();

    let stream = mux.open("echo").await;
    let (mut rd, mut wr) = tokio::io::split(stream);

    let writer = tokio::spawn(async move {
        wr.write_all(&payload_for_writer).await.unwrap();
        wr.shutdown().await.unwrap();
    });

    // Read the echo back, severing the link once we're mid-transfer so the
    // reconnect happens with bytes still in flight.
    let mut received = vec![0u8; payload.len()];
    let mut off = 0usize;
    let mut severed_once = false;
    while off < received.len() {
        let n = rd.read(&mut received[off..]).await.expect("read echo");
        assert!(n > 0, "unexpected EOF at {off}/{}", received.len());
        off += n;
        if !severed_once && off > payload.len() / 4 {
            severer.sever();
            severed_once = true;
        }
    }

    assert_eq!(
        received, payload,
        "echoed byte stream survived intact and in order"
    );
    writer.await.unwrap();
}

#[tokio::test]
async fn mux_stream_survives_reconnect() {
    tokio::time::timeout(TEST_TIMEOUT, mux_byte_stream_survives_reconnect())
        .await
        .expect("test timed out");
}

// ---------------------------------------------------------------------------
// Real HTTP-path reconnect: a severable wrapper around the real HttpDialer,
// driving the real axum /poll + /push + reqwest SSE stream.
// ---------------------------------------------------------------------------

/// Wraps an inner [`Dialer`], recording each connection's control so the test
/// can sever the live one (dropping the SSE stream and failing pushes).
struct SeverableDialer {
    inner: Arc<dyn Dialer>,
    current: Arc<Mutex<Option<Arc<ConnCtl>>>>,
}

impl SeverableDialer {
    fn sever(&self) {
        if let Some(ctl) = self.current.lock().unwrap().clone() {
            ctl.severed.store(true, Ordering::SeqCst);
            ctl.notify.notify_waiters();
        }
    }
}

#[async_trait]
impl Dialer for SeverableDialer {
    async fn dial(&self, ack: u64) -> Result<(Box<dyn LinkSink>, Box<dyn LinkSource>)> {
        let (sink, source) = self.inner.dial(ack).await?;
        let ctl = Arc::new(ConnCtl {
            severed: AtomicBool::new(false),
            notify: Notify::new(),
        });
        *self.current.lock().unwrap() = Some(ctl.clone());
        Ok((
            Box::new(SeverableSink {
                inner: sink,
                ctl: ctl.clone(),
            }),
            Box::new(SeverableSource {
                inner: Some(source),
                ctl,
            }),
        ))
    }
}

struct SeverableSink {
    inner: Box<dyn LinkSink>,
    ctl: Arc<ConnCtl>,
}

#[async_trait]
impl LinkSink for SeverableSink {
    fn batch_bytes(&self) -> Option<usize> {
        self.inner.batch_bytes()
    }
    async fn send(&mut self, body: Vec<u8>) -> Result<()> {
        if self.ctl.severed.load(Ordering::SeqCst) {
            bail!("severed");
        }
        self.inner.send(body).await
    }
}

struct SeverableSource {
    inner: Option<Box<dyn LinkSource>>,
    ctl: Arc<ConnCtl>,
}

#[async_trait]
impl LinkSource for SeverableSource {
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, LinkEnd> {
        if self.ctl.severed.load(Ordering::SeqCst) {
            self.inner = None; // drop the real SSE stream -> server sees the GET close
            return Ok(None);
        }
        let Some(inner) = self.inner.as_mut() else {
            return Ok(None);
        };
        tokio::select! {
            biased;
            _ = self.ctl.notify.notified() => { self.inner = None; Ok(None) }
            v = inner.recv() => v,
        }
    }
}

/// The real HTTP path (axum `/poll`+`/push`, reqwest SSE) survives a mid-session
/// SSE drop: the client re-GETs the same `sid` and the server resumes.
async fn http_path_survives_reconnect() {
    let server_kp = keys::generate().unwrap();
    let client_kp = keys::generate().unwrap();
    let server_priv = server_kp.private.clone();
    let client_pub = client_kp.public.clone();

    let router = transport_router(&Config::DEFAULT, move |t: ServerTransport| {
        let server_priv = server_priv.clone();
        let client_pub = client_pub.clone();
        async move {
            let mut chan = SecureChannel::responder(Box::new(t), &server_priv, &client_pub, &[])
                .await
                .expect("responder handshake");
            while let Ok(Some(msg)) = chan.recv().await {
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&msg);
                if chan.send(&reply).await.is_err() {
                    break;
                }
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let base = format!("http://{addr}");
    let dialer = Arc::new(SeverableDialer {
        inner: Arc::new(HttpDialer::new(&base, &Config::DEFAULT).unwrap()),
        current: Arc::new(Mutex::new(None)),
    });
    let severer = dialer.clone();
    let client_t = HttpClientTransport::over_dialer(dialer, &Config::DEFAULT)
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

    let severs = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        severer.sever();
    });

    const N: usize = 30;
    for i in 0..N {
        let msg = format!("http-{i}");
        chan.send(msg.as_bytes()).await.expect("send survives drop");
        let reply = chan.recv().await.expect("recv ok").expect("reply present");
        assert_eq!(reply, format!("echo:{msg}").into_bytes(), "message {i}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    severs.await.unwrap();
}

#[tokio::test]
async fn http_poll_reconnect_resumes_session() {
    tokio::time::timeout(TEST_TIMEOUT, http_path_survives_reconnect())
        .await
        .expect("test timed out");
}

/// An idle session is torn down after the grace period elapses with no
/// reconnect: once expired, a `push` for its `sid` reports the session gone.
#[tokio::test]
async fn idle_session_expires_after_grace() {
    let grace = Duration::from_millis(300);
    let cfg = ReliableConfig {
        session_grace_ms: 300,
        ..ReliableConfig::DEFAULT
    };
    let registry = SessionRegistry::new(
        cfg,
        MAX_UNAUTHENTICATED,
        move |mut t: ServerTransport| async move {
            // Keep the session alive until the pump signals EOF (expiry teardown).
            while let Ok(Some(_)) = t.recv().await {}
        },
    );

    // Attach once, then drop the connection (guard + sink) to simulate the
    // client vanishing without a reconnect.
    let attachment = registry.attach("idle-sess", 0, None).unwrap();
    drop(attachment);

    // Before grace elapses the session still exists.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        matches!(
            registry.push("idle-sess", vec![0]),
            PushResult::Ok | PushResult::Full
        ),
        "session should still exist before grace elapses"
    );

    // After the grace period with no reconnect, it is gone.
    tokio::time::sleep(grace + Duration::from_millis(300)).await;
    assert!(
        matches!(registry.push("idle-sess", vec![0]), PushResult::NotFound),
        "idle session should expire and be removed after the grace period"
    );
}

/// A down stream nobody reads must not stall the session: inbound segments
/// still reach the handler, and a finished handler still ends the session.
#[tokio::test]
async fn stalled_sse_stream_does_not_wedge_the_server_session() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let (got_tx, mut got_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let registry = SessionRegistry::new(
            ReliableConfig::DEFAULT,
            MAX_UNAUTHENTICATED,
            move |t: ServerTransport| {
                let got_tx = got_tx.clone();
                async move {
                    let (mut sink, mut source) = Box::new(t).split();
                    let flood = async {
                        for _ in 0..500 {
                            if sink.send(vec![0u8; 64]).await.is_err() {
                                return;
                            }
                        }
                    };
                    let recv = async {
                        if let Ok(Some(msg)) = source.recv().await {
                            let _ = got_tx.send(msg);
                        }
                    };
                    tokio::select! {
                        () = flood => {}
                        () = recv => {}
                    }
                }
            },
        );

        let attachment = registry.attach("stalled", 0, None).unwrap();
        let data = culvert::transport::reliable::Segment::Data {
            seq: 1,
            ack: 0,
            payload: b"up".to_vec(),
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !matches!(registry.push("stalled", data.encode()), PushResult::Ok) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "push never accepted"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let got = tokio::time::timeout(Duration::from_secs(5), got_rx.recv())
            .await
            .expect("inbound segment stuck behind a full down stream");
        assert_eq!(got.unwrap(), b"up");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !matches!(registry.push("stalled", vec![]), PushResult::NotFound) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "finished session lingers behind a stalled down stream"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        drop(attachment);
    })
    .await
    .expect("test timed out");
}

/// A down stream that always has room must not starve inbound segments: with
/// the handler sending as fast as the stream drains, what the client pushes
/// still reaches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_down_stream_does_not_starve_inbound_segments() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let (got_tx, mut got_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let registry = SessionRegistry::new(
            ReliableConfig::DEFAULT,
            MAX_UNAUTHENTICATED,
            move |t: ServerTransport| {
                let got_tx = got_tx.clone();
                async move {
                    let (mut sink, mut source) = Box::new(t).split();
                    let flood = async { while sink.send(vec![0u8; 64]).await.is_ok() {} };
                    let recv = async {
                        while let Ok(Some(msg)) = source.recv().await {
                            let _ = got_tx.send(msg);
                        }
                    };
                    tokio::join!(flood, recv);
                }
            },
        );
        let mut attachment = registry.attach("busy", 0, None).unwrap();
        let drain = tokio::spawn(async move { while attachment.sink_rx.recv().await.is_some() {} });
        for seq in 1..=200u64 {
            let data = culvert::transport::reliable::Segment::Data {
                seq,
                ack: 0,
                payload: seq.to_be_bytes().to_vec(),
            };
            assert!(
                matches!(registry.push("busy", data.encode()), PushResult::Ok),
                "push {seq} refused"
            );
            let got = tokio::time::timeout(Duration::from_secs(5), got_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("segment {seq} starved behind the down stream"));
            assert_eq!(got.unwrap(), seq.to_be_bytes());
        }
        drain.abort();
    })
    .await
    .expect("test timed out");
}

/// A `/push` body may carry several segments back to back; the server
/// delivers each, in order, and one alone still reads as before.
#[tokio::test]
async fn a_body_of_several_segments_delivers_each() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let (got_tx, mut got_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let registry = SessionRegistry::new(
            ReliableConfig::DEFAULT,
            MAX_UNAUTHENTICATED,
            move |mut t: ServerTransport| {
                let got_tx = got_tx.clone();
                async move {
                    while let Ok(Some(msg)) = t.recv().await {
                        let _ = got_tx.send(msg);
                    }
                }
            },
        );
        let _attachment = registry.attach("batched", 0, None).unwrap();
        let data = |seq: u64| culvert::transport::reliable::Segment::Data {
            seq,
            ack: 0,
            payload: vec![seq as u8; seq as usize * 100],
        };
        let mut body = data(1).encode();
        body.extend(culvert::transport::reliable::Segment::Ack { ack: 0 }.encode());
        body.extend(data(2).encode());
        body.extend(data(3).encode());
        assert!(matches!(registry.push("batched", body), PushResult::Ok));
        assert!(matches!(
            registry.push("batched", data(4).encode()),
            PushResult::Ok
        ));
        for seq in 1..=4u64 {
            let got = got_rx.recv().await.unwrap();
            assert_eq!(got, vec![seq as u8; seq as usize * 100], "segment {seq}");
        }
    })
    .await
    .expect("test timed out");
}

/// Fails its first dial, as a blip that outlasts one `/poll` attempt does:
/// the link stays down for `reliable.redial_backoff_initial_ms`.
struct Blip {
    inner: MemDialer,
    failed: AtomicBool,
}

#[async_trait]
impl Dialer for Blip {
    async fn dial(&self, ack: u64) -> Result<(Box<dyn LinkSink>, Box<dyn LinkSource>)> {
        if !self.failed.swap(true, Ordering::SeqCst) {
            bail!("blip");
        }
        self.inner.dial(ack).await
    }
}

/// Downloads whose windows add up to many times `reliable.max_unacked_bytes`
/// keep the server's resend buffer full, before and while the link is down:
/// it holds its writes back until acks free room, and every download
/// completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downloads_past_the_resend_cap_survive_a_drop() {
    const STREAMS: usize = 8;
    let rel = ReliableConfig {
        max_unacked_bytes: 64 * 1024,
        ..ReliableConfig::DEFAULT
    };
    let mux_cfg = MuxConfig {
        receive_window_bytes: 256 * 1024,
        ..sse_mux()
    };
    let window = u64::from(mux_cfg.receive_window_bytes);
    assert!(STREAMS as u64 * window >= 16 * rel.max_unacked_bytes);
    let payload: Arc<Vec<u8>> = Arc::new((0..4 * window).map(|i| (i % 251) as u8).collect());

    tokio::time::timeout(TEST_TIMEOUT, async {
        let server_kp = keys::generate().unwrap();
        let client_kp = keys::generate().unwrap();
        let (server_priv, client_pub) = (server_kp.private.clone(), client_kp.public.clone());
        let served = payload.clone();
        let registry = SessionRegistry::new(rel.clone(), MAX_UNAUTHENTICATED, move |t| {
            let (server_priv, client_pub) = (server_priv.clone(), client_pub.clone());
            let served = served.clone();
            async move {
                let chan = SecureChannel::responder(Box::new(t), &server_priv, &client_pub, &[])
                    .await
                    .expect("responder handshake");
                let mux = Arc::new(Mux::start(chan, false, mux_cfg, Peer::like(&mux_cfg)));
                while let Some((_dial, mut stream)) = mux.accept().await {
                    let served = served.clone();
                    tokio::spawn(async move {
                        let _ = stream.write_all(&served).await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        });
        let dialer = MemDialer::new(registry, "sess-cap");
        let severer = dialer.clone();
        let first = dialer.dial(0).await.expect("initial dial");
        let blip = Blip {
            inner: dialer,
            failed: AtomicBool::new(false),
        };
        let t = ClientTransport::spawn(Arc::new(blip), first, &rel);
        let chan =
            SecureChannel::initiator(Box::new(t), &client_kp.private, &server_kp.public, &[])
                .await
                .expect("initiator handshake");
        let mux = Arc::new(Mux::start(chan, true, mux_cfg, Peer::like(&mux_cfg)));

        let (started_tx, mut started) = mpsc::unbounded_channel();
        let downloads: Vec<_> = (0..STREAMS)
            .map(|n| {
                let (mux, started_tx) = (mux.clone(), started_tx.clone());
                tokio::spawn(async move {
                    let mut stream = mux.open(format!("file-{n}")).await;
                    let mut got = vec![0u8; 64 * 1024];
                    let n = stream.read(&mut got).await?;
                    got.truncate(n);
                    let _ = started_tx.send(());
                    stream.read_to_end(&mut got).await?;
                    Ok::<_, std::io::Error>(got)
                })
            })
            .collect();
        for _ in 0..STREAMS {
            started.recv().await.unwrap();
        }
        severer.sever();
        for (n, download) in downloads.into_iter().enumerate() {
            let got = download
                .await
                .unwrap()
                .unwrap_or_else(|e| panic!("stream {n}: {e}"));
            assert!(
                got == *payload,
                "stream {n}: {} of {} bytes",
                got.len(),
                payload.len()
            );
        }
        assert!(mux.down().is_none(), "{:?}", mux.down());
    })
    .await
    .expect("test timed out");
}
