//! Reliable delivery layer: turns an *unreliable, reconnectable* link into a
//! lossless, in-order, gap-free, deduplicated message pipe so the layers above
//! it (`SecureChannel`, `Mux`) never observe a transport drop.
//!
//! Why this lives below Noise: `Noise` transport state is stateful (per-direction
//! nonce counters), so a Noise message that is lost, reordered, or duplicated is
//! unrecoverable. This layer guarantees none of that ever reaches Noise, so the
//! secure channel and mux can be entirely oblivious to reconnects.
//!
//! ## Protocol
//!
//! Every message gets a monotonic per-direction sequence number (`seq`, starting
//! at 1). Each side keeps an **unacked resend buffer** of messages it has sent
//! but the peer has not yet acknowledged. The receiver acknowledges the highest
//! *contiguous* seq it has delivered upward; the sender prunes its buffer on ack
//! and **replays** every still-unacked message when a new connection is
//! established. The receiver **deduplicates** by seq (anything `< rx_expected` is
//! a replay and dropped) and refuses to deliver a gap (anything `> rx_expected`
//! is dropped and waits for the in-order replay), so upward delivery is always
//! exactly-once and in order.
//!
//! Acks piggyback on every outbound `Data` and are otherwise flushed as a
//! standalone `Ack` on a short timer (`reliable.ack_flush_ms`) so a pure receiver still
//! releases the sender's buffer promptly without an ack storm.
//!
//! ## Bounds
//!
//! The unacked buffer is capped at `reliable.max_unacked_bytes`: once it holds
//! that much, the pump takes no more outbound messages until acks free room,
//! so the layer above waits rather than the session ending. Every open stream
//! may have a window in flight, so a link that drops or slows with many busy
//! streams reaches the cap in normal operation; a peer that stops acking for
//! good is caught by the mux's dead-peer deadline or the session grace.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{
    recv_closed, send_closed, AbortOnDrop, ChannelSink, ChannelSource, EndSlot, LinkEnd, Transport,
    TransportSink, TransportSource,
};
use crate::config::{ms, ReliableConfig};

// ---------------------------------------------------------------------------
// Wire segment
// ---------------------------------------------------------------------------

/// Worst-case bytes a `Data` segment's encoding adds to its payload: the
/// variant tag, two `u64` varints and a length varint for one Noise message.
pub const SEGMENT_OVERHEAD: usize = 1 + 10 + 10 + 3;

/// One reliability-layer unit on the wire (below Noise, above the raw link).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Segment {
    /// A sequenced payload plus a piggybacked ack of the sender's receive side.
    /// A byte string encodes exactly as a sequence of `u8` does, so either
    /// reads the other.
    Data {
        seq: u64,
        ack: u64,
        #[serde(with = "serde_bytes")]
        payload: Vec<u8>,
    },
    /// A standalone acknowledgement carrying no payload.
    Ack { ack: u64 },
}

impl Segment {
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("Segment serialization is infallible")
    }
    pub fn decode(bytes: &[u8]) -> Result<Segment> {
        postcard::from_bytes(bytes).map_err(|e| anyhow!("decode segment: {e}"))
    }

    /// The first segment of a body of several back to back, and the rest.
    pub fn take(bytes: &[u8]) -> Result<(Segment, &[u8])> {
        postcard::take_from_bytes(bytes).map_err(|e| anyhow!("decode segment: {e}"))
    }
}

// ---------------------------------------------------------------------------
// Endpoint: the pure seq/ack/resend/dedup state machine (no I/O)
// ---------------------------------------------------------------------------

/// Per-connection-independent reliability state for one direction pair.
pub struct Endpoint {
    /// Last seq we assigned to an outbound message (0 = none yet).
    tx_seq: u64,
    /// Sent-but-unacked messages, ascending by seq.
    unacked: VecDeque<(u64, Vec<u8>)>,
    unacked_bytes: usize,
    max_unacked_bytes: usize,
    /// Next inbound seq we will deliver upward (starts at 1).
    rx_expected: u64,
    /// We have received data whose ack we have not yet put on the wire.
    ack_owed: bool,
    undecodable_seen: bool,
}

impl Endpoint {
    pub fn new(max_unacked_bytes: usize) -> Self {
        Endpoint {
            tx_seq: 0,
            unacked: VecDeque::new(),
            unacked_bytes: 0,
            max_unacked_bytes,
            rx_expected: 1,
            ack_owed: false,
            undecodable_seen: false,
        }
    }

    /// Highest contiguous seq we have delivered upward (0 = none).
    pub fn highest_delivered(&self) -> u64 {
        self.rx_expected - 1
    }

    /// The resend buffer is under its cap, so another message may be sent.
    /// The one taken last may carry it past the cap by its own size.
    pub fn has_room(&self) -> bool {
        self.unacked_bytes < self.max_unacked_bytes
    }

    /// Assign the next seq, buffer the payload for possible replay, and return
    /// the `Data` segment to put on the wire. Piggybacks our current ack.
    pub fn queue_outbound(&mut self, payload: Vec<u8>) -> Segment {
        self.tx_seq += 1;
        let seq = self.tx_seq;
        self.unacked_bytes += payload.len();
        self.unacked.push_back((seq, payload.clone()));
        self.ack_owed = false; // this Data carries our ack
        Segment::Data {
            seq,
            ack: self.highest_delivered(),
            payload,
        }
    }

    /// Prune unacked messages the peer has confirmed (`seq <= ack`).
    pub fn on_ack(&mut self, ack: u64) {
        while let Some((seq, payload)) = self.unacked.front() {
            if *seq <= ack {
                self.unacked_bytes -= payload.len();
                self.unacked.pop_front();
            } else {
                break;
            }
        }
    }

    /// Process an inbound `Data`. Returns the payload to deliver upward, or
    /// `None` if it was a duplicate replay or an out-of-order gap.
    pub fn on_data(&mut self, seq: u64, ack: u64, payload: Vec<u8>) -> Option<Vec<u8>> {
        self.on_ack(ack);
        if seq == self.rx_expected {
            self.rx_expected += 1;
            self.ack_owed = true;
            Some(payload)
        } else {
            // Duplicate (< expected) or gap (> expected): drop. Re-owe an ack so
            // the peer re-learns our contiguous point and stops replaying.
            self.ack_owed = true;
            None
        }
    }

    /// All still-unacked messages as `Data` segments, for replay on (re)connect.
    /// Also (re)asserts our current ack, so this doubles as a resync.
    pub fn replay(&mut self) -> Vec<Segment> {
        let ack = self.highest_delivered();
        self.ack_owed = false;
        self.unacked
            .iter()
            .map(|(seq, payload)| Segment::Data {
                seq: *seq,
                ack,
                payload: payload.clone(),
            })
            .collect()
    }

    /// Take a standalone ack if one is owed.
    pub fn take_ack(&mut self) -> Option<Segment> {
        if self.ack_owed {
            self.ack_owed = false;
            Some(Segment::Ack {
                ack: self.highest_delivered(),
            })
        } else {
            None
        }
    }

    pub fn ack_owed(&self) -> bool {
        self.ack_owed
    }
}

// ---------------------------------------------------------------------------
// Link abstraction (one physical connection's two halves)
// ---------------------------------------------------------------------------

/// The outbound half of one physical connection (client: POST `/push`).
#[async_trait]
pub trait LinkSink: Send {
    /// Send one body: an encoded [`Segment`], or several back to back when
    /// [`LinkSink::batch_bytes`] allows. `Err` means this connection is dead.
    async fn send(&mut self, body: Vec<u8>) -> Result<()>;
    /// The most bytes of segments one body may carry, if the peer takes more
    /// than one per body; read again after every send.
    fn batch_bytes(&self) -> Option<usize> {
        None
    }
}

/// The inbound half of one physical connection (client: the SSE `/poll` stream).
#[async_trait]
pub trait LinkSource: Send {
    /// Next encoded [`Segment`]; `Ok(None)` when this connection is dead and
    /// another may resume it, `Err` when the transport must end.
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, LinkEnd>;
}

/// The server holds no session for a resume (it restarted, or the session
/// expired). Nothing can be replayed into a fresh session, so the client
/// transport ends and the caller starts a new one.
#[derive(Debug)]
pub struct SessionGone;

impl std::fmt::Display for SessionGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("server has no session to resume")
    }
}

impl std::error::Error for SessionGone {}

/// Opens fresh connections for the client pump, telling the peer our highest
/// contiguously-delivered seq so it can prune and replay. Fails with
/// [`SessionGone`] when the session cannot be resumed.
#[async_trait]
pub trait Dialer: Send + Sync + 'static {
    async fn dial(&self, ack: u64) -> Result<(Box<dyn LinkSink>, Box<dyn LinkSource>)>;
}

// ---------------------------------------------------------------------------
// Client transport
// ---------------------------------------------------------------------------

/// Reliable client transport: a handle over a background pump that owns the
/// reconnect loop and the resend buffer. Implements [`Transport`], so the layers
/// above it are unchanged.
pub struct ClientTransport {
    outbound_tx: mpsc::Sender<Vec<u8>>,
    deliver_rx: mpsc::Receiver<Vec<u8>>,
    /// The reconnect pump, aborted once neither this handle nor any split half
    /// remains.
    pump: Arc<AbortOnDrop>,
    ended: EndSlot,
    /// Resolves once the pump has posted everything sent before the sink closed.
    flushed: oneshot::Receiver<()>,
}

#[async_trait]
impl Transport for ClientTransport {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        // A full channel is backpressure: the pump drains it onto the wire.
        self.outbound_tx
            .send(msg)
            .await
            .map_err(|_| send_closed(&self.ended, "reliable client pump stopped"))
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        match self.deliver_rx.recv().await {
            Some(msg) => Ok(Some(msg)),
            None => recv_closed(&self.ended),
        }
    }

    fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>) {
        let ClientTransport {
            outbound_tx,
            deliver_rx,
            pump,
            ended,
            flushed,
        } = *self;
        (
            Box::new(
                ChannelSink::new(outbound_tx, Some(pump.clone()))
                    .ending(ended.clone())
                    .flushed(flushed),
            ),
            Box::new(ChannelSource::new(deliver_rx, Some(pump)).ending(ended)),
        )
    }

    fn name(&self) -> &'static str {
        "sse"
    }
}

impl ClientTransport {
    /// Spawn the client pump over `dialer`, using `first` as the already-open
    /// initial connection.
    pub fn spawn(
        dialer: Arc<dyn Dialer>,
        first: (Box<dyn LinkSink>, Box<dyn LinkSource>),
        cfg: &ReliableConfig,
    ) -> ClientTransport {
        let cap = cfg.channel_capacity as usize;
        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(cap);
        let (deliver_tx, deliver_rx) = mpsc::channel::<Vec<u8>>(cap);
        let ended = EndSlot::default();
        let (flushed_tx, flushed) = oneshot::channel();
        let pump = tokio::spawn(client_pump(
            dialer,
            first,
            outbound_rx,
            deliver_tx,
            cfg.clone(),
            ended.clone(),
            flushed_tx,
        ));
        ClientTransport {
            outbound_tx,
            deliver_rx,
            pump: Arc::new(AbortOnDrop(pump)),
            ended,
            flushed,
        }
    }
}

type Posting = Pin<Box<dyn Future<Output = (Box<dyn LinkSink>, Result<()>)> + Send>>;

fn post(mut sink: Box<dyn LinkSink>, body: Vec<u8>) -> Posting {
    Box::pin(async move {
        let sent = sink.send(body).await;
        (sink, sent)
    })
}

/// Encoded segments waiting to be posted, and their bytes.
#[derive(Default)]
struct Backlog {
    segments: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl Backlog {
    fn push(&mut self, segment: &Segment) {
        let encoded = segment.encode();
        self.bytes += encoded.len();
        self.segments.push_back(encoded);
    }

    /// The next body: one segment, or as many as fit `batch` bytes.
    fn body(&mut self, batch: Option<usize>) -> Option<Vec<u8>> {
        let mut body = self.segments.pop_front()?;
        if let Some(batch) = batch {
            while let Some(next) = self.segments.front() {
                if body.len() + next.len() > batch {
                    break;
                }
                body.extend_from_slice(next);
                self.segments.pop_front();
            }
        }
        self.bytes -= body.len();
        Some(body)
    }
}

/// Resolves with the in-flight send's result; pends while nothing is in flight.
async fn in_flight<T>(fut: &mut Option<Pin<Box<dyn Future<Output = T> + Send>>>) -> T {
    match fut.as_mut() {
        Some(f) => f.await,
        None => std::future::pending().await,
    }
}

/// When a standalone ack becomes due: `flush` after it was first owed.
fn ack_due(endpoint: &Endpoint, due: &mut Option<Instant>, flush: Duration) -> Option<Instant> {
    if endpoint.ack_owed() {
        Some(*due.get_or_insert_with(|| Instant::now() + flush))
    } else {
        *due = None;
        None
    }
}

async fn sleep_until_some(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// One send at a time keeps segments in order on the wire; the in-flight send
/// runs beside `source.recv()`, so a slow upload never stalls the down stream.
/// Toward a link that takes several segments per send, what is sent while a
/// send is in flight waits for the next one, up to its batch; otherwise the
/// next message is taken only once everything before it is posted. Once the
/// outbound channel closes and everything sent is posted, the pump returns,
/// dropping `_flushed`.
async fn client_pump(
    dialer: Arc<dyn Dialer>,
    first: (Box<dyn LinkSink>, Box<dyn LinkSource>),
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    deliver_tx: mpsc::Sender<Vec<u8>>,
    cfg: ReliableConfig,
    ended: EndSlot,
    _flushed: oneshot::Sender<()>,
) {
    let mut endpoint = Endpoint::new(cfg.max_unacked_bytes as usize);
    let ack_flush = ms(cfg.ack_flush_ms);
    let backoff_max = ms(cfg.redial_backoff_max_ms);
    let mut conn = Some(first);
    let mut closed = false;

    loop {
        let (sink, mut source) = match conn.take() {
            Some(c) => c,
            None => {
                let mut backoff = ms(cfg.redial_backoff_initial_ms);
                loop {
                    match dialer.dial(endpoint.highest_delivered()).await {
                        Ok(c) => break c,
                        Err(e) if e.is::<SessionGone>() => {
                            let _ = ended.set(LinkEnd::SessionGone);
                            return;
                        }
                        Err(_) => {
                            tokio::time::sleep(backoff).await;
                            backoff = (backoff * 2).min(backoff_max);
                        }
                    }
                }
            }
        };

        let mut batch = sink.batch_bytes();
        let mut backlog = Backlog::default();
        for segment in endpoint.replay() {
            backlog.push(&segment);
        }
        let mut idle = Some(sink);
        let mut posting: Option<Posting> = None;
        let mut ack_at = None;

        loop {
            if let Some(sink) = idle.take() {
                match backlog.body(batch) {
                    Some(body) => posting = Some(post(sink, body)),
                    None if closed => return,
                    None => idle = Some(sink),
                }
            }
            let ack_at = ack_due(&endpoint, &mut ack_at, ack_flush)
                .filter(|_| idle.is_some() || batch.is_some());
            let take = !closed
                && endpoint.has_room()
                && (idle.is_some() || batch.is_some_and(|batch| backlog.bytes < batch));

            tokio::select! {
                (sink, sent) = in_flight(&mut posting) => {
                    posting = None;
                    if sent.is_err() {
                        break; // reconnect
                    }
                    batch = sink.batch_bytes();
                    idle = Some(sink);
                }
                () = sleep_until_some(ack_at) => {
                    if let Some(segment) = endpoint.take_ack() {
                        backlog.push(&segment);
                    }
                }
                outbound = outbound_rx.recv(), if take => match outbound {
                    None => closed = true, // transport handle closed or dropped
                    Some(payload) => backlog.push(&endpoint.queue_outbound(payload)),
                },
                incoming = source.recv() => match incoming {
                    Ok(None) => break, // reconnect
                    // With the receive half gone, what arrives still acks
                    // what this side posts while its sink flushes.
                    Ok(Some(bytes)) => {
                        handle_incoming(&mut endpoint, &bytes, &deliver_tx).await;
                    }
                    Err(end) => {
                        tracing::warn!("closing: {end}");
                        let _ = ended.set(end);
                        return;
                    }
                },
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Server session
// ---------------------------------------------------------------------------

/// The handler-facing transport for one server session. Persists across `/poll`
/// reconnects; implements [`Transport`], so the handler (Noise + mux) is unchanged.
pub struct ServerTransport {
    outbound_tx: mpsc::Sender<Vec<u8>>,
    deliver_rx: mpsc::Receiver<Vec<u8>>,
    /// Counts this session against the unauthenticated-session cap until the
    /// peer authenticates or the session ends.
    unauthenticated: Option<OwnedSemaphorePermit>,
    /// Where the `/poll` that started the session came from.
    remote: Option<String>,
    ended: EndSlot,
    /// Resolves once the pump has handed down what was sent before the sink
    /// closed, or gave up.
    flushed: oneshot::Receiver<()>,
}

#[async_trait]
impl Transport for ServerTransport {
    async fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        self.outbound_tx
            .send(msg)
            .await
            .map_err(|_| send_closed(&self.ended, "server session pump stopped"))
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        match self.deliver_rx.recv().await {
            Some(msg) => Ok(Some(msg)),
            None => recv_closed(&self.ended),
        }
    }

    fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>) {
        let ServerTransport {
            outbound_tx,
            deliver_rx,
            unauthenticated,
            remote: _,
            ended,
            flushed,
        } = *self;
        let owner = unauthenticated.map(|permit| Arc::new(permit) as super::Owner);
        (
            Box::new(
                ChannelSink::new(outbound_tx, owner.clone())
                    .ending(ended.clone())
                    .flushed(flushed),
            ),
            Box::new(ChannelSource::new(deliver_rx, owner).ending(ended)),
        )
    }

    fn name(&self) -> &'static str {
        "sse"
    }

    fn authenticated(&mut self) {
        self.unauthenticated = None;
    }

    fn remote(&self) -> Option<&str> {
        self.remote.as_deref()
    }
}

/// A `/poll` connection event handed to a session's pump.
enum PollEvent {
    /// A new `/poll` arrived: stream down `sink`, and the client has delivered
    /// up to `ack` (prune + replay).
    Attach {
        sink: mpsc::Sender<Vec<u8>>,
        ack: u64,
        generation: u64,
    },
    /// The `/poll` SSE stream for `generation` was dropped (client disconnected).
    Detach { generation: u64 },
}

struct SessionHandle {
    poll_tx: mpsc::Sender<PollEvent>,
    segin_tx: mpsc::Sender<Vec<u8>>,
    next_generation: AtomicU64,
    pump: JoinHandle<()>,
    handler: JoinHandle<()>,
}

type Handler = dyn Fn(ServerTransport) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync;

/// Registry of live server sessions, keyed by `sid`. A session outlives any one
/// `/poll` request and is re-attachable by `sid`.
pub struct SessionRegistry {
    cfg: ReliableConfig,
    handler: Arc<Handler>,
    sessions: Arc<StdMutex<HashMap<String, SessionHandle>>>,
    /// One permit per session whose peer has not authenticated yet.
    unauthenticated: Arc<Semaphore>,
    max_unauthenticated: u32,
    refusing: AtomicBool,
}

/// Why a `/poll` cannot attach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A resume of a session this server does not hold.
    Gone,
    /// A new session while the unauthenticated-session cap is reached.
    Busy,
}

/// What a `/poll` handler needs to build its SSE response.
pub struct Attachment {
    /// Encoded segments to stream down as SSE `data:` events.
    pub sink_rx: mpsc::Receiver<Vec<u8>>,
    /// Sends a `Detach` for `generation` when dropped (SSE stream torn down).
    pub guard: DetachGuard,
}

/// Fires a `Detach` for its generation when the SSE stream is dropped.
pub struct DetachGuard {
    poll_tx: mpsc::Sender<PollEvent>,
    generation: u64,
}

impl Drop for DetachGuard {
    fn drop(&mut self) {
        let _ = self.poll_tx.try_send(PollEvent::Detach {
            generation: self.generation,
        });
    }
}

impl SessionRegistry {
    /// At most `max_unauthenticated` sessions may await their peer's
    /// authentication at once.
    pub fn new<F, Fut>(
        cfg: ReliableConfig,
        max_unauthenticated: u32,
        handler: F,
    ) -> Arc<SessionRegistry>
    where
        F: Fn(ServerTransport) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Arc::new(SessionRegistry {
            cfg,
            handler: Arc::new(move |t| {
                Box::pin(handler(t)) as Pin<Box<dyn Future<Output = ()> + Send>>
            }),
            sessions: Arc::new(StdMutex::new(HashMap::new())),
            unauthenticated: Arc::new(Semaphore::new(max_unauthenticated as usize)),
            max_unauthenticated,
            refusing: AtomicBool::new(false),
        })
    }

    /// Handle a `GET /poll?sid&ack` from `remote`: create the session if new,
    /// then attach a fresh SSE sink and hand back the receiver to stream.
    pub fn attach(
        self: &Arc<Self>,
        sid: &str,
        ack: u64,
        remote: Option<String>,
    ) -> Result<Attachment, Refusal> {
        let mut sessions = self.sessions.lock().unwrap();
        // Drop a session whose pump has already exited (expired/hard-closed).
        if let Some(h) = sessions.get(sid) {
            if h.pump.is_finished() {
                sessions.remove(sid);
            }
        }
        if !sessions.contains_key(sid) {
            if ack > 0 {
                return Err(Refusal::Gone);
            }
            let Ok(permit) = self.unauthenticated.clone().try_acquire_owned() else {
                if !self.refusing.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        "refusing new /poll sessions: {} are awaiting authentication \
                         (transport.sse.max_unauthenticated_sessions)",
                        self.max_unauthenticated
                    );
                }
                return Err(Refusal::Busy);
            };
            self.refusing.store(false, Ordering::Relaxed);
            let handle = self.spawn_session(sid.to_string(), permit, remote);
            sessions.insert(sid.to_string(), handle);
        }
        let handle = sessions.get(sid).unwrap();
        let generation = handle.next_generation.fetch_add(1, Ordering::Relaxed);
        let (sink_tx, sink_rx) = mpsc::channel::<Vec<u8>>(self.cfg.channel_capacity as usize);
        let _ = handle.poll_tx.try_send(PollEvent::Attach {
            sink: sink_tx,
            ack,
            generation,
        });
        let guard = DetachGuard {
            poll_tx: handle.poll_tx.clone(),
            generation,
        };
        Ok(Attachment { sink_rx, guard })
    }

    /// Handle a `POST /push?sid`: feed the body (an encoded segment) to the
    /// session's pump. Returns whether the session exists / is alive.
    pub fn push(&self, sid: &str, body: Vec<u8>) -> PushResult {
        let tx = {
            let sessions = self.sessions.lock().unwrap();
            sessions.get(sid).map(|h| h.segin_tx.clone())
        };
        match tx {
            Some(tx) => match tx.try_send(body) {
                Ok(()) => PushResult::Ok,
                Err(mpsc::error::TrySendError::Full(body)) => {
                    // Rare: apply backpressure by awaiting is not possible here
                    // (sync lock released); treat as retryable.
                    let _ = body;
                    PushResult::Full
                }
                Err(mpsc::error::TrySendError::Closed(_)) => PushResult::Gone,
            },
            None => PushResult::NotFound,
        }
    }

    fn spawn_session(
        self: &Arc<Self>,
        sid: String,
        permit: OwnedSemaphorePermit,
        remote: Option<String>,
    ) -> SessionHandle {
        let cap = self.cfg.channel_capacity as usize;
        let (poll_tx, poll_rx) = mpsc::channel::<PollEvent>(cap);
        let (segin_tx, segin_rx) = mpsc::channel::<Vec<u8>>(cap);
        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(cap);
        let (deliver_tx, deliver_rx) = mpsc::channel::<Vec<u8>>(cap);

        let ended = EndSlot::default();
        let (flushed_tx, flushed) = oneshot::channel();
        let transport = ServerTransport {
            outbound_tx,
            deliver_rx,
            unauthenticated: Some(permit),
            remote,
            ended: ended.clone(),
            flushed,
        };
        let handler = (self.handler)(transport);
        let handler = tokio::spawn(handler);

        let sessions = self.sessions.clone();
        let pump = tokio::spawn(server_pump(
            self.cfg.clone(),
            poll_rx,
            segin_rx,
            outbound_rx,
            deliver_tx,
            sessions,
            sid,
            ended,
            flushed_tx,
        ));

        SessionHandle {
            poll_tx,
            segin_tx,
            next_generation: AtomicU64::new(0),
            pump,
            handler,
        }
    }
}

pub enum PushResult {
    Ok,
    Full,
    NotFound,
    Gone,
}

/// Segments bound for the attached SSE stream go through `backlog`, handed to
/// the stream only as it has room, so a slow down stream never stalls inbound
/// segments, attaches or teardown. Inbound segments are taken first: a down
/// stream that always has room would otherwise leave them queued until
/// `/push` refuses more.
#[allow(clippy::too_many_arguments)]
async fn server_pump(
    cfg: ReliableConfig,
    mut poll_rx: mpsc::Receiver<PollEvent>,
    mut segin_rx: mpsc::Receiver<Vec<u8>>,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    deliver_tx: mpsc::Sender<Vec<u8>>,
    sessions: Arc<StdMutex<HashMap<String, SessionHandle>>>,
    sid: String,
    ended: EndSlot,
    _flushed: oneshot::Sender<()>,
) {
    let grace = ms(cfg.session_grace_ms);
    let ack_flush = ms(cfg.ack_flush_ms);
    let backlog_cap = cfg.channel_capacity as usize;
    let mut endpoint = Endpoint::new(cfg.max_unacked_bytes as usize);
    let mut sink: Option<mpsc::Sender<Vec<u8>>> = None;
    let mut backlog: VecDeque<Segment> = VecDeque::new();
    let mut current_generation: u64 = 0;
    // When disconnected, the session lives until this deadline.
    let mut expiry: Option<Instant> = Some(Instant::now() + grace);
    let mut ack_at = None;
    // The handler has dropped its transport; `drained` once its last queued
    // message is in the resend buffer.
    let mut handler_done = false;
    let mut drained = false;

    loop {
        let attached = sink.is_some();
        if drained && (!attached || backlog.is_empty()) {
            break;
        }
        let ack_at =
            ack_due(&endpoint, &mut ack_at, ack_flush).filter(|_| attached && backlog.is_empty());
        // A finished handler's last messages are taken past the cap: they
        // are at most one channel's worth, and nothing else would drain them.
        let take_outbound = !drained
            && (handler_done
                || (endpoint.has_room() && (!attached || backlog.len() < backlog_cap)));

        tokio::select! {
            biased;
            () = sleep_until_some(expiry) => {
                if !drained {
                    let _ = ended.set(LinkEnd::Expired);
                }
                break;
            }
            () = deliver_tx.closed(), if !handler_done => handler_done = true,
            incoming = segin_rx.recv() => match incoming {
                None => break,
                Some(bytes) => {
                    if !handle_incoming(&mut endpoint, &bytes, &deliver_tx).await {
                        handler_done = true;
                    }
                }
            },
            permit = room(sink.clone().filter(|_| !backlog.is_empty())) => match permit {
                Some(permit) => {
                    let segment = backlog.pop_front().expect("room is awaited only with a backlog");
                    permit.send(segment.encode());
                }
                None => {
                    sink = None;
                    backlog.clear();
                    expiry = Some(Instant::now() + grace);
                }
            },
            () = sleep_until_some(ack_at) => {
                if let Some(segment) = endpoint.take_ack() {
                    backlog.push_back(segment);
                }
            }
            event = poll_rx.recv() => match event {
                None => break, // registry dropped
                Some(PollEvent::Attach { sink: new_sink, ack, generation }) => {
                    current_generation = generation;
                    endpoint.on_ack(ack);
                    if !drained {
                        expiry = None;
                    }
                    backlog = endpoint.replay().into();
                    backlog.push_back(Segment::Ack { ack: endpoint.highest_delivered() });
                    sink = Some(new_sink);
                }
                Some(PollEvent::Detach { generation }) => {
                    if generation == current_generation {
                        sink = None;
                        backlog.clear();
                        expiry = Some(Instant::now() + grace);
                    }
                }
            },
            outbound = outbound_rx.recv(), if take_outbound => match outbound {
                None => {
                    drained = true;
                    expiry = Some(Instant::now() + ms(cfg.final_flush_ms));
                }
                Some(payload) => {
                    let segment = endpoint.queue_outbound(payload);
                    // Detached, the segment waits in the resend buffer for the next attach.
                    if attached {
                        backlog.push_back(segment);
                    }
                }
            },
        }
    }

    // Teardown: dropping deliver_tx signals EOF to the handler (Noise recv ->
    // None -> mux tears down); remove ourselves from the registry.
    drop(deliver_tx);
    sessions.lock().unwrap().remove(&sid);
}

/// Resolves once the SSE stream can take a segment (`None` if it is gone);
/// pends without one.
async fn room(sink: Option<mpsc::Sender<Vec<u8>>>) -> Option<mpsc::OwnedPermit<Vec<u8>>> {
    match sink {
        Some(s) => s.reserve_owned().await.ok(),
        None => std::future::pending().await,
    }
}

// ---------------------------------------------------------------------------
// Shared inbound handling
// ---------------------------------------------------------------------------

/// Decode and process one inbound body: one encoded segment, or several back
/// to back. Delivers in-order payloads upward. Returns `false` if the upper
/// layer has gone away (deliver failed).
async fn handle_incoming(
    endpoint: &mut Endpoint,
    mut bytes: &[u8],
    deliver_tx: &mpsc::Sender<Vec<u8>>,
) -> bool {
    while !bytes.is_empty() {
        let segment = match Segment::take(bytes) {
            Ok((segment, rest)) => {
                bytes = rest;
                segment
            }
            Err(e) => {
                if !endpoint.undecodable_seen {
                    endpoint.undecodable_seen = true;
                    tracing::warn!("dropping undecodable segments: {e:#}");
                }
                return true;
            }
        };
        match segment {
            Segment::Ack { ack } => endpoint.on_ack(ack),
            Segment::Data { seq, ack, payload } => {
                if let Some(payload) = endpoint.on_data(seq, ack, payload) {
                    if deliver_tx.send(payload).await.is_err() {
                        return false;
                    }
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hitting the unauthenticated-session cap warns once; a session admitted
    /// after it ends that episode, so the next one warns again.
    #[tokio::test]
    async fn the_session_cap_warns_once_per_episode() {
        let (held_tx, mut held_rx) = mpsc::unbounded_channel::<ServerTransport>();
        let registry = SessionRegistry::new(ReliableConfig::DEFAULT, 1, move |t| {
            let held_tx = held_tx.clone();
            async move {
                let _ = held_tx.send(t);
            }
        });
        let mut attached = vec![];
        let lines = crate::testlog::capture(|| {
            attached.push(registry.attach("a", 0, None).unwrap());
            for sid in ["b", "c", "d"] {
                assert_eq!(registry.attach(sid, 0, None).err(), Some(Refusal::Busy));
            }
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("WARN"), "{lines:?}");

        held_rx.recv().await.unwrap().authenticated();
        let lines = crate::testlog::capture(|| {
            attached.push(registry.attach("e", 0, None).unwrap());
            for sid in ["f", "g"] {
                assert_eq!(registry.attach(sid, 0, None).err(), Some(Refusal::Busy));
            }
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
    }

    #[test]
    fn dedup_drops_replayed_seqs() {
        let mut ep = Endpoint::new(1024);
        assert_eq!(ep.on_data(1, 0, b"a".to_vec()), Some(b"a".to_vec()));
        assert_eq!(ep.on_data(2, 0, b"b".to_vec()), Some(b"b".to_vec()));
        // Replay of 1 and 2 must not be delivered again.
        assert_eq!(ep.on_data(1, 0, b"a".to_vec()), None);
        assert_eq!(ep.on_data(2, 0, b"b".to_vec()), None);
        // Next in-order still delivers.
        assert_eq!(ep.on_data(3, 0, b"c".to_vec()), Some(b"c".to_vec()));
        assert_eq!(ep.highest_delivered(), 3);
    }

    #[test]
    fn gap_is_dropped_until_replayed_in_order() {
        let mut ep = Endpoint::new(1024);
        assert_eq!(ep.on_data(1, 0, b"a".to_vec()), Some(b"a".to_vec()));
        // A future seq (gap) is not delivered out of order.
        assert_eq!(ep.on_data(3, 0, b"c".to_vec()), None);
        // The in-order replay fills the gap, then 3 delivers.
        assert_eq!(ep.on_data(2, 0, b"b".to_vec()), Some(b"b".to_vec()));
        assert_eq!(ep.on_data(3, 0, b"c".to_vec()), Some(b"c".to_vec()));
    }

    #[test]
    fn ack_prunes_unacked_and_replay_carries_the_rest() {
        let mut ep = Endpoint::new(1024);
        let _ = ep.queue_outbound(b"one".to_vec()); // seq 1
        let _ = ep.queue_outbound(b"two".to_vec()); // seq 2
        let _ = ep.queue_outbound(b"three".to_vec()); // seq 3
        ep.on_ack(1); // peer confirmed seq 1
        let replay = ep.replay();
        let seqs: Vec<u64> = replay
            .iter()
            .map(|s| match s {
                Segment::Data { seq, .. } => *seq,
                _ => panic!("replay must be Data"),
            })
            .collect();
        assert_eq!(seqs, vec![2, 3]);
    }

    #[test]
    fn room_ends_at_the_cap_and_an_ack_frees_it() {
        let mut ep = Endpoint::new(1024);
        let _ = ep.queue_outbound(vec![0u8; 1023]);
        assert!(ep.has_room());
        let _ = ep.queue_outbound(vec![0u8; 1023]);
        assert!(!ep.has_room());
        ep.on_ack(1);
        assert!(ep.has_room());
    }

    const SIZE: usize = 100;

    /// Five messages of `SIZE` fill it.
    const FIVE: ReliableConfig = ReliableConfig {
        max_unacked_bytes: 4 * SIZE as u64 + 1,
        ..ReliableConfig::DEFAULT
    };

    fn message(n: u64) -> Vec<u8> {
        vec![n as u8; SIZE]
    }

    /// The seqs of the `Data` segments in `bodies`.
    fn data_seqs(bodies: impl IntoIterator<Item = Vec<u8>>) -> Vec<u64> {
        let mut seqs = vec![];
        for body in bodies {
            let mut rest = &body[..];
            while !rest.is_empty() {
                let (segment, more) = Segment::take(rest).unwrap();
                if let Segment::Data { seq, .. } = segment {
                    seqs.push(seq);
                }
                rest = more;
            }
        }
        seqs
    }

    fn drain(rx: &mut mpsc::Receiver<Vec<u8>>) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    }

    /// With time paused the clock moves only once every task waits, so this
    /// returns when the pumps have done all they can.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    /// A detached session whose handler sends past the cap keeps what fits
    /// and holds the rest back rather than ending; once the client acks, the
    /// rest goes down.
    #[tokio::test(start_paused = true)]
    async fn a_full_resend_buffer_holds_the_server_back() {
        let (poll_tx, poll_rx) = mpsc::channel(4);
        let (segin_tx, segin_rx) = mpsc::channel(4);
        let (outbound_tx, outbound_rx) = mpsc::channel(64);
        let (deliver_tx, _deliver_rx) = mpsc::channel(4);
        let ended = EndSlot::default();
        let (flushed, _) = oneshot::channel();
        let pump = tokio::spawn(server_pump(
            FIVE,
            poll_rx,
            segin_rx,
            outbound_rx,
            deliver_tx,
            Arc::default(),
            "s".into(),
            ended.clone(),
            flushed,
        ));
        for n in 1..=8 {
            outbound_tx.send(message(n)).await.unwrap();
        }
        settle().await;
        let (sink, mut down) = mpsc::channel(64);
        poll_tx
            .send(PollEvent::Attach {
                sink,
                ack: 0,
                generation: 0,
            })
            .await
            .unwrap();
        settle().await;
        assert_eq!(data_seqs(drain(&mut down)), [1, 2, 3, 4, 5]);
        segin_tx
            .send(Segment::Ack { ack: 5 }.encode())
            .await
            .unwrap();
        settle().await;
        assert_eq!(data_seqs(drain(&mut down)), [6, 7, 8]);
        assert_eq!(ended.get(), None);
        pump.abort();
    }

    struct NoRedial;

    #[async_trait]
    impl Dialer for NoRedial {
        async fn dial(&self, _ack: u64) -> Result<(Box<dyn LinkSink>, Box<dyn LinkSource>)> {
            Err(SessionGone.into())
        }
    }

    struct Recording(mpsc::Sender<Vec<u8>>);

    #[async_trait]
    impl LinkSink for Recording {
        async fn send(&mut self, body: Vec<u8>) -> Result<()> {
            self.0.send(body).await?;
            Ok(())
        }
    }

    struct Fed(mpsc::Receiver<Vec<u8>>);

    #[async_trait]
    impl LinkSource for Fed {
        async fn recv(&mut self) -> Result<Option<Vec<u8>>, LinkEnd> {
            Ok(self.0.recv().await)
        }
    }

    /// The client likewise posts what fits, holds the rest back without
    /// ending, and posts it once the server acks.
    #[tokio::test(start_paused = true)]
    async fn a_full_resend_buffer_holds_the_client_back() {
        let (posted_tx, mut posted) = mpsc::channel(64);
        let (down_tx, down_rx) = mpsc::channel(4);
        let mut t = ClientTransport::spawn(
            Arc::new(NoRedial),
            (Box::new(Recording(posted_tx)), Box::new(Fed(down_rx))),
            &FIVE,
        );
        for n in 1..=8 {
            t.send(message(n)).await.unwrap();
        }
        settle().await;
        assert_eq!(data_seqs(drain(&mut posted)), [1, 2, 3, 4, 5]);
        down_tx
            .send(Segment::Ack { ack: 5 }.encode())
            .await
            .unwrap();
        settle().await;
        assert_eq!(data_seqs(drain(&mut posted)), [6, 7, 8]);
        assert_eq!(t.ended.get(), None);
    }

    /// `Segment` as it was before `Data` carried a byte string.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    enum SequenceSegment {
        Data {
            seq: u64,
            ack: u64,
            payload: Vec<u8>,
        },
        Ack {
            ack: u64,
        },
    }

    #[test]
    fn data_is_the_same_bytes_as_a_sequence_of_u8() {
        for len in [0, 1, 127, 128, 300, 16_384, crate::secure::NOISE_MSG_MAX] {
            let payload: Vec<u8> = (0..len).map(|i| (i * 7 % 256) as u8).collect();
            for (seq, ack) in [(1, 0), (128, 127), (u64::MAX, u64::MAX)] {
                let ours = Segment::Data {
                    seq,
                    ack,
                    payload: payload.clone(),
                };
                let theirs = SequenceSegment::Data {
                    seq,
                    ack,
                    payload: payload.clone(),
                };
                let theirs_wire = postcard::to_stdvec(&theirs).unwrap();
                assert_eq!(ours.encode(), theirs_wire, "len {len} seq {seq}");
                assert_eq!(Segment::decode(&theirs_wire).unwrap(), ours);
                let back: SequenceSegment = postcard::from_bytes(&ours.encode()).unwrap();
                assert_eq!(back, theirs);
            }
        }
    }

    #[test]
    fn segment_roundtrips() {
        let d = Segment::Data {
            seq: 9,
            ack: 4,
            payload: vec![1, 2, 3],
        };
        assert_eq!(Segment::decode(&d.encode()).unwrap(), d);
        let a = Segment::Ack { ack: 7 };
        assert_eq!(Segment::decode(&a.encode()).unwrap(), a);
    }
}
