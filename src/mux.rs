//! Stream multiplexer (M3): many logical byte streams over one `SecureChannel`,
//! each `Frame::Data` chunk mapping to exactly one Noise message, with
//! credit-based backpressure per stream.
//!
//! **Stream id scheme:** the initiator allocates odd ids (1, 3, 5, ...), the
//! responder allocates even ids (2, 4, 6, ...) for streams it opens locally.
//! This avoids collisions without a negotiation round-trip.
//!
//! **Flow control:** each side advertises its per-stream receive window in
//! its handshake ([`MuxConfig::receive_window_bytes`]), and every stream
//! direction opens with the receiver's window as the sender's credit. A
//! sender spends credit before putting bytes on the wire (waiting once it is
//! exhausted); the receiver holds at most its window per stream, failing a
//! stream whose peer overruns it, and returns credit with `Credit` frames as
//! the local consumer drains: once [`MuxConfig::credit_batch_bytes`] are
//! consumed, or as soon as more than half the window is outstanding. A peer
//! that advertises no window (a build before advertising) is sent
//! [`MuxConfig::unadvertised_window_bytes`], credited on every read and never
//! bounded. Toward every peer, credit short of a chunk is spent at once.
//!
//! Send, receive and keepalive run **concurrently** over the split
//! [`SecureChannel`]: a writer drains the outgoing frame queue (one `Frame` per
//! Noise message, so concurrent streams never interleave partial writes), a
//! reader dispatches incoming frames, and a pinger feeds `Ping` into the queue.
//! A slow outbound send never stalls inbound processing, so inbound `Credit`
//! keeps unblocking writers (no head-of-line blocking between directions).
//! Each stream queues at most [`MuxConfig::send_queue_bytes`] of `Data` ahead
//! of the writer, so every frame waits behind a few chunks per busy stream
//! rather than behind their windows.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{ready, Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

use crate::config::{ms, MuxConfig};
use crate::proto::{Admitted, Bye, Frame, StreamId};
use crate::secure::{DecryptError, SecureChannel, SecureReader, SecureWriter};
use crate::transport::LinkEnd;

type Inbound = io::Result<Vec<u8>>;

/// A frame for the writer, holding its stream's send-queue room until it is
/// on the transport.
struct Outgoing {
    frame: Frame,
    _queued: Option<OwnedSemaphorePermit>,
    /// The writer stops once this frame is on the transport.
    last: bool,
}

impl From<Frame> for Outgoing {
    fn from(frame: Frame) -> Self {
        Outgoing {
            frame,
            _queued: None,
            last: false,
        }
    }
}

type WriteTx = mpsc::UnboundedSender<Outgoing>;

/// What the peer announced about itself in its handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// It pings, so it is held to [`MuxConfig::dead_peer_timeout_ms`].
    pub pings: bool,
    /// Its per-stream receive window; `None` from a build that predates
    /// advertising one.
    pub window: Option<u32>,
    /// It answers `TimedPing`, so pings time the round trip.
    pub pongs: bool,
}

impl Peer {
    /// A peer of this build running `cfg`.
    pub fn like(cfg: &MuxConfig) -> Peer {
        Peer {
            pings: true,
            window: Some(cfg.receive_window_bytes),
            pongs: true,
        }
    }
}

/// When this side returns credit, and how much it holds per stream.
#[derive(Debug, Clone, Copy)]
struct Receiving {
    /// The window the peer was told; `None` toward a peer that never read it.
    window: Option<usize>,
    batch: usize,
}

impl Receiving {
    /// Whether `consumed` uncredited bytes, out of `outstanding` received and
    /// not yet credited, are due back to the peer.
    fn credit_due(&self, consumed: usize, outstanding: usize) -> bool {
        match self.window {
            None => consumed > 0,
            Some(window) => consumed >= self.batch || (consumed > 0 && outstanding > window / 2),
        }
    }
}

/// Per-stream state visible to the mux's read loop (routing table entry).
struct StreamHandle {
    /// Delivers `Data` payloads (in order) to the local `Stream` reader.
    /// `None` once the peer has sent `Close` (half-close: dropping the sender
    /// surfaces as EOF to the local reader) or the mux has gone down.
    inbound_tx: Option<mpsc::UnboundedSender<Inbound>>,
    /// Bytes received and not yet credited back.
    outstanding: Arc<AtomicUsize>,
    /// Remaining send-window for this stream, replenished by inbound `Credit`
    /// frames from the peer. Closed when the mux goes down.
    send_credit: Arc<Semaphore>,
    refusal: Arc<OnceLock<Refused>>,
}

impl StreamHandle {
    fn fail_inbound(&mut self, why: &'static str) {
        if let Some(tx) = self.inbound_tx.take() {
            let _ = tx.send(Err(io::Error::new(io::ErrorKind::ConnectionAborted, why)));
        }
    }

    fn fail(&mut self) {
        self.fail_inbound("tunnel down");
        self.send_credit.close();
    }

    /// The peer dropped the stream for `reason`: it reads and writes no more.
    fn refused(&mut self, reason: String) {
        let refused = Refused(reason);
        if let Some(tx) = self.inbound_tx.take() {
            let _ = tx.send(Err(refused.clone().into()));
        }
        let _ = self.refusal.set(refused);
        self.send_credit.close();
    }
}

/// The peer closed a stream with a reason: it did not take the stream on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the peer refused the stream: {}", self.0)
    }
}

impl std::error::Error for Refused {}

impl Refused {
    /// The refusal an I/O error on a stream carries, if any.
    pub fn of(e: &io::Error) -> Option<&Refused> {
        e.get_ref()?.downcast_ref()
    }
}

impl From<Refused> for io::Error {
    fn from(refused: Refused) -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionRefused, refused)
    }
}

/// Why a stream write failed: the peer's refusal, else the tunnel.
fn write_failed(refusal: &OnceLock<Refused>) -> io::Error {
    match refusal.get() {
        Some(refused) => refused.clone().into(),
        None => tunnel_down(),
    }
}

/// The routing table. Once `down`, every present and future stream is failed:
/// reads error after draining what already arrived, writes error.
struct Table {
    streams: HashMap<StreamId, StreamHandle>,
    /// How many streams are open, for [`Mux::idle`].
    open: watch::Sender<usize>,
    down: watch::Sender<bool>,
    send_window: usize,
    send_queue: usize,
    receiving: Receiving,
    admitted: watch::Sender<Option<Admitted>>,
    /// Why the peer ended the session, if it said.
    bye: Option<Bye>,
    /// Why the mux went down, first cause only.
    why: Option<Down>,
}

impl Table {
    fn shared(cfg: &MuxConfig, peer: Peer) -> SharedTable {
        let send_window = peer.window.unwrap_or(cfg.unadvertised_window_bytes);
        Arc::new(StdMutex::new(Table {
            streams: HashMap::new(),
            open: watch::Sender::new(0),
            down: watch::Sender::new(false),
            send_window: send_window as usize,
            send_queue: cfg.send_queue_bytes.max(cfg.max_chunk_bytes) as usize,
            receiving: Receiving {
                window: peer.window.map(|_| cfg.receive_window_bytes as usize),
                batch: cfg.credit_batch_bytes as usize,
            },
            admitted: watch::Sender::new(None),
            bye: None,
            why: None,
        }))
    }

    fn register(&mut self, id: StreamId) -> Registered {
        let send_credit = Arc::new(Semaphore::new(self.send_window));
        let outstanding = Arc::new(AtomicUsize::new(0));
        let refusal = Arc::new(OnceLock::new());
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let mut handle = StreamHandle {
            inbound_tx: Some(inbound_tx),
            outstanding: outstanding.clone(),
            send_credit: send_credit.clone(),
            refusal: refusal.clone(),
        };
        if *self.down.borrow() {
            handle.fail();
        }
        self.streams.insert(id, handle);
        self.open.send_replace(self.streams.len());
        Registered {
            send_credit,
            send_queue: Arc::new(Semaphore::new(self.send_queue)),
            outstanding,
            inbound_rx,
            receiving: self.receiving,
            refusal,
        }
    }

    fn fail_all(&mut self, why: Down) {
        self.why.get_or_insert(why);
        self.down.send_replace(true);
        for handle in self.streams.values_mut() {
            handle.fail();
        }
    }
}

struct Registered {
    send_credit: Arc<Semaphore>,
    send_queue: Arc<Semaphore>,
    outstanding: Arc<AtomicUsize>,
    inbound_rx: mpsc::UnboundedReceiver<Inbound>,
    receiving: Receiving,
    refusal: Arc<OnceLock<Refused>>,
}

type SharedTable = Arc<StdMutex<Table>>;

/// What the driver measures of the link, read from any task.
struct Gauges {
    start: Instant,
    /// When a frame last arrived from the peer, after `start`.
    heard_ms: AtomicU64,
    /// `Data` payload bytes carried each way.
    sent: AtomicU64,
    received: AtomicU64,
    /// The latest ping round trip; 0 before the first.
    rtt_us: AtomicU64,
}

impl Gauges {
    fn new() -> Gauges {
        Gauges {
            start: Instant::now(),
            heard_ms: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
            rtt_us: AtomicU64::new(0),
        }
    }

    fn now_us(&self) -> u64 {
        self.start.elapsed().as_micros() as u64
    }

    fn heard(&self) {
        let after = self.start.elapsed().as_millis() as u64;
        self.heard_ms.store(after, Ordering::Relaxed);
    }

    fn heard_ago(&self) -> Duration {
        self.start
            .elapsed()
            .saturating_sub(ms(self.heard_ms.load(Ordering::Relaxed)))
    }

    fn pong(&self, sent_us: u64) {
        let rtt = self.now_us().saturating_sub(sent_us).max(1);
        self.rtt_us.store(rtt, Ordering::Relaxed);
    }
}

fn tunnel_down() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "tunnel down")
}

/// A logical multiplexed byte stream. Implements [`AsyncRead`] + [`AsyncWrite`]
/// so it can be used directly with `tokio::io::copy_bidirectional`.
pub struct Stream {
    id: StreamId,
    write_tx: WriteTx,
    send_credit: Arc<Semaphore>,
    /// Room for this stream's `Data` between here and the transport.
    send_queue: Arc<Semaphore>,
    inbound_rx: mpsc::UnboundedReceiver<Inbound>,
    read_buf: Vec<u8>,
    read_pos: usize,
    /// An inbound error that arrived behind bytes already handed out.
    read_err: Option<io::Error>,
    outstanding: Arc<AtomicUsize>,
    /// Bytes handed to the local reader and not yet credited back.
    consumed: usize,
    receiving: Receiving,
    write_fut: Option<Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>>,
    table: SharedTable,
    max_chunk: usize,
    /// Whether `Close` (our half-close) has been sent; it is sent exactly once.
    write_close_sent: bool,
    refusal: Arc<OnceLock<Refused>>,
}

impl Stream {
    fn new(id: StreamId, write_tx: WriteTx, table: SharedTable, max_chunk: usize) -> Self {
        let registered = table.lock().unwrap().register(id);
        Stream {
            id,
            write_tx,
            send_credit: registered.send_credit,
            send_queue: registered.send_queue,
            inbound_rx: registered.inbound_rx,
            read_buf: Vec::new(),
            read_pos: 0,
            read_err: None,
            outstanding: registered.outstanding,
            consumed: 0,
            receiving: registered.receiving,
            write_fut: None,
            table,
            max_chunk,
            write_close_sent: false,
            refusal: registered.refusal,
        }
    }

    pub fn id(&self) -> StreamId {
        self.id
    }

    /// Drop the stream, telling the peer why it was not taken on or failed:
    /// sent even after our half-close, it stops the peer's writes too.
    pub fn refuse(mut self, reason: String) {
        let close = Frame::Close {
            id: self.id,
            error: Some(reason),
        };
        let _ = self.write_tx.send(close.into());
        self.write_close_sent = true;
    }

    fn send_close(&mut self) {
        if !self.write_close_sent {
            let close = Frame::Close {
                id: self.id,
                error: None,
            };
            let _ = self.write_tx.send(close.into());
            self.write_close_sent = true;
        }
    }

    fn return_credit(&mut self, delivered: usize) {
        self.consumed += delivered;
        let outstanding = self.outstanding.load(Ordering::Acquire);
        if !self.receiving.credit_due(self.consumed, outstanding) {
            return;
        }
        self.outstanding.fetch_sub(self.consumed, Ordering::AcqRel);
        let credit = Frame::Credit {
            id: self.id,
            bytes: self.consumed as u32,
        };
        let _ = self.write_tx.send(credit.into());
        self.consumed = 0;
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.send_close();
        let mut table = self.table.lock().unwrap();
        table.streams.remove(&self.id);
        let open = table.streams.len();
        table.open.send_replace(open);
    }
}

impl AsyncRead for Stream {
    /// Fills `buf` from every payload already queued, waiting only while
    /// nothing has been delivered.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut delivered = 0;
        while buf.remaining() > 0 {
            if self.read_pos < self.read_buf.len() {
                let start = self.read_pos;
                let n = (self.read_buf.len() - start).min(buf.remaining());
                buf.put_slice(&self.read_buf[start..start + n]);
                self.read_pos += n;
                delivered += n;
                continue;
            }
            if let Some(e) = self.read_err.take() {
                if delivered == 0 {
                    return Poll::Ready(Err(e));
                }
                self.read_err = Some(e);
                break;
            }
            match self.inbound_rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    self.read_buf = chunk;
                    self.read_pos = 0;
                }
                Poll::Ready(Some(Err(e))) => self.read_err = Some(e),
                Poll::Ready(None) => break, // peer closed: EOF once drained
                Poll::Pending if delivered == 0 => return Poll::Pending,
                Poll::Pending => break,
            }
        }
        if delivered > 0 {
            self.return_credit(delivered);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            if let Some(fut) = self.write_fut.as_mut() {
                let res = ready!(fut.as_mut().poll(cx));
                self.write_fut = None;
                return Poll::Ready(res);
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let mut chunk = buf[..buf.len().min(self.max_chunk)].to_vec();
            let id = self.id;
            let credit = self.send_credit.clone();
            let send_queue = self.send_queue.clone();
            let write_tx = self.write_tx.clone();
            let refusal = self.refusal.clone();
            self.write_fut = Some(Box::pin(async move {
                // Waiting here until the peer grants credit IS the
                // backpressure. Whatever credit there is goes out at once,
                // so a sender never waits on more than the window holds.
                credit
                    .acquire()
                    .await
                    .map_err(|_| write_failed(&refusal))?
                    .forget();
                let more = (chunk.len() - 1).min(credit.available_permits());
                if more > 0 {
                    credit
                        .try_acquire_many(more as u32)
                        .map_err(|_| write_failed(&refusal))?
                        .forget();
                }
                chunk.truncate(1 + more);
                let n = chunk.len();
                // Taken without awaiting when there is room, so the queue
                // costs a busy writer no extra cooperative yields.
                let queued = match send_queue.clone().try_acquire_many_owned(n as u32) {
                    Ok(queued) => queued,
                    Err(_) => send_queue
                        .acquire_many_owned(n as u32)
                        .await
                        .map_err(|_| tunnel_down())?,
                };
                let data = Outgoing {
                    frame: Frame::Data { id, bytes: chunk },
                    _queued: Some(queued),
                    last: false,
                };
                write_tx.send(data).map_err(|_| tunnel_down())?;
                Ok(n)
            }));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        // Half-close only: our read direction stays open until the Stream drops.
        self.send_close();
        Poll::Ready(Ok(()))
    }
}

/// Owns a `SecureChannel` and multiplexes many `Stream`s over it.
///
/// The mux goes down when the transport ends, a frame fails to decrypt, the
/// peer falls silent past [`MuxConfig::dead_peer_timeout_ms`], or [`Mux::close`] is called.
/// Going down fails every stream (open or opened later) and ends `accept`.
pub struct Mux {
    write_tx: WriteTx,
    next_id: AtomicU32,
    table: SharedTable,
    accept_rx: AsyncMutex<mpsc::UnboundedReceiver<(String, Stream)>>,
    driver: JoinHandle<()>,
    /// Closed once the driver has ended, a finish flushed.
    driven: watch::Receiver<()>,
    max_chunk: usize,
    gauges: Arc<Gauges>,
}

impl Drop for Mux {
    fn drop(&mut self) {
        self.close();
    }
}

impl Mux {
    /// Spawns the driver over `secure` and returns a handle to open and accept
    /// streams. `is_initiator` picks this side's id parity; `peer` is what the
    /// peer announced in its handshake.
    pub fn start(secure: SecureChannel, is_initiator: bool, cfg: MuxConfig, peer: Peer) -> Mux {
        let deadline = peer.pings.then_some(ms(cfg.dead_peer_timeout_ms));
        let max_chunk = cfg.max_chunk_bytes as usize;
        let (write_tx, write_rx) = mpsc::unbounded_channel();
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let table = Table::shared(&cfg, peer);
        let gauges = Arc::new(Gauges::new());
        let (driving, driven) = watch::channel(());
        let driver = tokio::spawn(drive(
            driving,
            secure,
            write_rx,
            write_tx.clone(),
            table.clone(),
            accept_tx,
            Pinging {
                every: ms(cfg.keepalive_interval_ms),
                timed: peer.pongs,
            },
            deadline,
            ms(cfg.dead_peer_timeout_ms),
            max_chunk,
            gauges.clone(),
        ));
        Mux {
            write_tx,
            next_id: AtomicU32::new(if is_initiator { 1 } else { 2 }),
            table,
            accept_rx: AsyncMutex::new(accept_rx),
            driver,
            driven,
            max_chunk,
            gauges,
        }
    }

    /// Open a new logical stream; the peer will see `Open{dial}` and (in the
    /// forwarder) dial that endpoint on its side. On a downed mux the stream
    /// is born failed.
    pub async fn open(&self, dial: impl Into<String>) -> Stream {
        let id = self.next_id.fetch_add(2, Ordering::Relaxed);
        let stream = Stream::new(
            id,
            self.write_tx.clone(),
            self.table.clone(),
            self.max_chunk,
        );
        let open = Frame::Open {
            id,
            dial: dial.into(),
        };
        let _ = self.write_tx.send(open.into());
        stream
    }

    /// Wait for the next peer-initiated `Open`, returning its dial spec and a
    /// stream handle to relay to/from the locally dialed endpoint. `None` once
    /// the mux is down.
    pub async fn accept(&self) -> Option<(String, Stream)> {
        self.accept_rx.lock().await.recv().await
    }

    /// Tell the peer its session is admitted.
    pub fn admit(&self, admitted: Admitted) {
        let _ = self.write_tx.send(Frame::Admitted(admitted).into());
    }

    /// End the session from this side: `bye`, if the peer takes part in
    /// admission, else a `Ping`, goes out behind every frame already queued,
    /// and the mux goes down ([`Mux::closed`]); the transport then flushes
    /// ([`Mux::flushed`]) unless [`Mux::close`] cuts it short. Frames queued
    /// after this are never sent.
    pub fn finish(&self, bye: Option<Bye>) {
        let _ = self.write_tx.send(Outgoing {
            frame: bye.map_or(Frame::Ping, Frame::Bye),
            _queued: None,
            last: true,
        });
    }

    /// The peer's verdict on this session: `Some` once it is admitted, `None`
    /// if the mux goes down first ([`Mux::bye`] then says why, if the peer
    /// did).
    pub async fn admission(&self) -> Option<Admitted> {
        let (mut admitted, mut down) = {
            let table = self.table.lock().unwrap();
            (table.admitted.subscribe(), table.down.subscribe())
        };
        tokio::select! {
            biased;
            Ok(admitted) = admitted.wait_for(Option::is_some) => admitted.clone(),
            _ = down.wait_for(|down| *down) => None,
        }
    }

    /// Resolves once no stream is open.
    pub async fn idle(&self) {
        let mut open = self.table.lock().unwrap().open.subscribe();
        let _ = open.wait_for(|n| *n == 0).await;
    }

    /// Why the peer ended the session, if it said.
    pub fn bye(&self) -> Option<Bye> {
        self.table.lock().unwrap().bye.clone()
    }

    /// How long ago the last frame arrived from the peer, or the mux started
    /// if none has.
    pub fn heard_ago(&self) -> Duration {
        self.gauges.heard_ago()
    }

    /// The latest ping round trip, once one has been timed.
    pub fn rtt(&self) -> Option<Duration> {
        match self.gauges.rtt_us.load(Ordering::Relaxed) {
            0 => None,
            us => Some(Duration::from_micros(us)),
        }
    }

    /// Resolves once the mux is down and, after a [`Mux::finish`], the
    /// transport has put everything sent on the network: what a process
    /// waits for before it exits.
    pub async fn flushed(&self) {
        let mut driven = self.driven.clone();
        while driven.changed().await.is_ok() {}
    }

    /// Take the mux down now, dropping whatever is still queued.
    pub fn close(&self) {
        self.driver.abort();
        self.table.lock().unwrap().fail_all(Down::Closed);
    }

    /// Why the mux went down; `None` while it is up.
    pub fn down(&self) -> Option<Down> {
        self.table.lock().unwrap().why.clone()
    }

    /// `Data` payload bytes sent and received so far.
    pub fn moved(&self) -> (u64, u64) {
        (
            self.gauges.sent.load(Ordering::Relaxed),
            self.gauges.received.load(Ordering::Relaxed),
        )
    }

    pub fn is_down(&self) -> bool {
        *self.table.lock().unwrap().down.borrow()
    }

    /// Resolves once the mux is down. Independent of any stream, so a relay
    /// can drop its local socket even while it is only waiting to read it.
    pub fn closed(&self) -> impl Future<Output = ()> + Send + 'static {
        self.watch().closed()
    }

    /// Whether the mux is down, for a holder that must not keep it up: the
    /// last [`Mux`] dropped takes it down.
    pub fn watch(&self) -> DownWatch {
        DownWatch(self.table.lock().unwrap().down.subscribe())
    }
}

/// See [`Mux::watch`].
#[derive(Clone)]
pub struct DownWatch(watch::Receiver<bool>);

impl DownWatch {
    pub fn is_down(&self) -> bool {
        *self.0.borrow()
    }

    pub async fn closed(mut self) {
        let _ = self.0.wait_for(|down| *down).await;
    }
}

/// Why the mux went down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Down {
    /// [`Mux::close`] on this side.
    Closed,
    /// This side finished the session ([`Mux::finish`]).
    SaidBye,
    /// The peer sent a `Bye`, which [`Mux::bye`] holds.
    PeerBye,
    /// The transport ended without a reason.
    PeerClosed,
    /// No frame arrived from the peer within the dead-peer bound.
    PeerSilent(Duration),
    /// A message from the peer failed to decrypt.
    Decrypt(String),
    /// The link ended for a reason of its own.
    Link(LinkEnd),
    /// Sending or receiving failed.
    Transport(String),
}

impl std::fmt::Display for Down {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Down::Closed => f.write_str("closed"),
            Down::SaidBye => f.write_str("finished"),
            Down::PeerBye => f.write_str("the peer ended the session"),
            Down::PeerClosed => f.write_str("transport closed"),
            Down::PeerSilent(limit) => write!(f, "peer silent for {limit:?}"),
            Down::Decrypt(e) | Down::Transport(e) => f.write_str(e),
            Down::Link(end) => write!(f, "{end}"),
        }
    }
}

impl std::error::Error for Down {}

impl Down {
    /// A failed send or receive, by what failed it.
    fn failed(what: &str, e: &anyhow::Error) -> Down {
        if let Some(end) = e.chain().find_map(|c| c.downcast_ref::<LinkEnd>()) {
            return Down::Link(*end);
        }
        if e.chain().any(|c| c.is::<DecryptError>()) {
            return Down::Decrypt(format!("{e:#}"));
        }
        Down::Transport(format!("{what} failed: {e:#}"))
    }
}

/// How this side pings: every so often, timing the round trip when the
/// peer answers.
struct Pinging {
    every: Duration,
    timed: bool,
}

/// Runs the writer, reader and pinger concurrently in one task; whichever
/// ends first takes the mux down.
#[allow(clippy::too_many_arguments)]
async fn drive(
    _driving: watch::Sender<()>,
    secure: SecureChannel,
    write_rx: mpsc::UnboundedReceiver<Outgoing>,
    write_tx: WriteTx,
    table: SharedTable,
    accept_tx: mpsc::UnboundedSender<(String, Stream)>,
    pinging: Pinging,
    deadline: Option<Duration>,
    dead_peer: Duration,
    max_chunk: usize,
    gauges: Arc<Gauges>,
) {
    let (mut writer, reader) = secure.into_split();
    let reading = read_loop(
        reader, &table, &accept_tx, &write_tx, deadline, max_chunk, &gauges,
    );
    tokio::pin!(reading);
    let down = tokio::select! {
        down = write_loop(&mut writer, write_rx, &gauges) => match down {
            // A peer that hung up may have sent frames this side has not
            // read yet; they are delivered before the streams fail.
            Down::Transport(_) | Down::Link(_) => {
                tokio::time::timeout(dead_peer, &mut reading).await.unwrap_or(down)
            }
            down => down,
        },
        down = &mut reading => down,
        down = ping_loop(&write_tx, pinging, &gauges) => down,
    };
    match &down {
        Down::SaidBye | Down::PeerBye => tracing::debug!("mux down: {down}"),
        _ => tracing::info!("mux down: {down}"),
    }
    let finished = down == Down::SaidBye;
    table.lock().unwrap().fail_all(down);
    if finished {
        if let Err(e) = writer.close().await {
            tracing::debug!("flushing the finished session failed: {e:#}");
        }
    }
}

/// Drains the outgoing frame queue onto the wire, one `Frame` per Noise
/// message. Being the sole writer, it can never interleave partial frames.
async fn write_loop(
    writer: &mut SecureWriter,
    mut write_rx: mpsc::UnboundedReceiver<Outgoing>,
    gauges: &Gauges,
) -> Down {
    while let Some(out) = write_rx.recv().await {
        if let Err(e) = writer.send(&out.frame.encode()).await {
            return Down::failed("send", &e);
        }
        if let Frame::Data { bytes, .. } = &out.frame {
            gauges.sent.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        }
        if out.last {
            return Down::SaidBye;
        }
    }
    Down::Closed
}

async fn ping_loop(write_tx: &WriteTx, pinging: Pinging, gauges: &Gauges) -> Down {
    let mut tick = tokio::time::interval(pinging.every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let ping = match pinging.timed {
            true => Frame::TimedPing(gauges.now_us()),
            false => Frame::Ping,
        };
        if write_tx.send(ping.into()).is_err() {
            return Down::Closed;
        }
    }
}

/// Reads incoming frames and dispatches them. Runs concurrently with the
/// writer, so inbound `Credit` frames are processed even while an outbound
/// send is slow. With a `deadline`, every gap between inbound frames, the
/// first counted from the handshake, must stay under it.
async fn read_loop(
    mut reader: SecureReader,
    table: &SharedTable,
    accept_tx: &mpsc::UnboundedSender<(String, Stream)>,
    write_tx: &WriteTx,
    deadline: Option<Duration>,
    max_chunk: usize,
    gauges: &Gauges,
) -> Down {
    let mut undecodable_seen = false;
    loop {
        let next = match deadline {
            Some(limit) => match tokio::time::timeout(limit, reader.recv()).await {
                Ok(next) => next,
                Err(_) => return Down::PeerSilent(limit),
            },
            None => reader.recv().await,
        };
        let bytes = match next {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Down::PeerClosed,
            Err(e) => return Down::failed("receive", &e),
        };
        gauges.heard();
        let frame = match Frame::decode(&bytes) {
            Ok(frame) => frame,
            Err(e) => {
                if !undecodable_seen {
                    undecodable_seen = true;
                    tracing::warn!("dropping undecodable frames from the peer: {e:#}");
                }
                continue;
            }
        };
        match frame {
            Frame::Open { id, dial } => {
                if *table.lock().unwrap().down.borrow() {
                    return Down::Closed;
                }
                let stream = Stream::new(id, write_tx.clone(), table.clone(), max_chunk);
                if accept_tx.send((dial, stream)).is_err() {
                    return Down::Closed;
                }
            }
            Frame::Data { id, bytes } => {
                gauges
                    .received
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                let mut table = table.lock().unwrap();
                let window = table.receiving.window;
                // Unknown/half-closed stream id: peer raced a Close; drop silently.
                if let Some(handle) = table.streams.get_mut(&id) {
                    if let Some(tx) = &handle.inbound_tx {
                        let len = bytes.len();
                        let held = handle.outstanding.fetch_add(len, Ordering::AcqRel) + len;
                        if let Some(window) = window.filter(|window| held > *window) {
                            tracing::warn!(
                                "stream {id}: the peer sent {held} bytes against a {window} byte window; failing the stream"
                            );
                            handle.fail_inbound("the peer overran the stream's receive window");
                        } else {
                            let _ = tx.send(Ok(bytes));
                        }
                    }
                }
            }
            Frame::Credit { id, bytes } => {
                let sem = table
                    .lock()
                    .unwrap()
                    .streams
                    .get(&id)
                    .map(|h| h.send_credit.clone());
                if let Some(sem) = sem {
                    sem.add_permits(bytes as usize);
                }
            }
            Frame::Close { id, error } => {
                if let Some(handle) = table.lock().unwrap().streams.get_mut(&id) {
                    match error {
                        Some(reason) => handle.refused(reason),
                        // Half-close: only the peer's write direction is
                        // done; ours (send_credit) stays live.
                        None => handle.inbound_tx = None,
                    }
                }
            }
            Frame::Ping => {}
            Frame::TimedPing(sent_us) => {
                let _ = write_tx.send(Frame::Pong(sent_us).into());
            }
            Frame::Pong(sent_us) => gauges.pong(sent_us),
            Frame::Admitted(admitted) => {
                table.lock().unwrap().admitted.send_replace(Some(admitted));
            }
            Frame::Bye(bye) => {
                table.lock().unwrap().bye = Some(bye);
                return Down::PeerBye;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use anyhow::anyhow;
    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc as tokio_mpsc;

    use crate::transport::{ChannelSource, Transport, TransportSink, TransportSource};

    /// Drive one side of a full-duplex stream: write `to_send` and concurrently
    /// read `expect_len` bytes back, returning what was read.
    async fn duplex(stream: Stream, to_send: Vec<u8>, expect_len: usize) -> Vec<u8> {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let writer = tokio::spawn(async move {
            wr.write_all(&to_send).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let mut got = vec![0u8; expect_len];
        rd.read_exact(&mut got).await.unwrap();
        writer.await.unwrap();
        got
    }

    async fn mux_pair() -> (Mux, Mux) {
        let server = crate::keys::generate().unwrap();
        let client = crate::keys::generate().unwrap();
        let (a, b) = crate::transport::mem::duplex();

        let client_fut =
            SecureChannel::initiator(Box::new(a), &client.private, &server.public, &[]);
        let server_fut =
            SecureChannel::responder(Box::new(b), &server.private, &client.public, &[]);
        let (c, s) = tokio::join!(client_fut, server_fut);
        let client_chan = c.expect("client handshake");
        let server_chan = s.expect("server handshake");

        (
            Mux::start(
                client_chan,
                true,
                MuxConfig::DEFAULT,
                Peer::like(&MuxConfig::DEFAULT),
            ),
            Mux::start(
                server_chan,
                false,
                MuxConfig::DEFAULT,
                Peer::like(&MuxConfig::DEFAULT),
            ),
        )
    }

    #[tokio::test]
    async fn stream_delivers_payload_larger_than_the_window_intact_and_in_order() {
        let (client_mux, server_mux) = mux_pair().await;

        let mut client_stream = client_mux.open("test-endpoint").await;
        let (dial, mut server_stream) =
            tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
                .await
                .expect("accept timed out")
                .expect("accept returned None");
        assert_eq!(dial, "test-endpoint");

        // 3x the initial window, so the writer must block at least twice on
        // credit replenishment for the whole payload to get through.
        let payload: Vec<u8> = (0..(MuxConfig::DEFAULT.receive_window_bytes as usize * 3))
            .map(|i| (i % 251) as u8)
            .collect();
        let payload_for_writer = payload.clone();

        let writer = tokio::spawn(async move {
            client_stream.write_all(&payload_for_writer).await.unwrap();
            client_stream.flush().await.unwrap();
        });

        let mut received = vec![0u8; payload.len()];
        tokio::time::timeout(
            Duration::from_secs(5),
            server_stream.read_exact(&mut received),
        )
        .await
        .expect("read timed out")
        .unwrap();

        assert_eq!(received, payload);
        tokio::time::timeout(Duration::from_secs(5), writer)
            .await
            .expect("writer timed out")
            .unwrap();
    }

    #[tokio::test]
    async fn concurrent_streams_do_not_cross_talk() {
        let (client_mux, server_mux) = mux_pair().await;

        let mut s1 = client_mux.open("stream-a").await;
        let mut s2 = client_mux.open("stream-b").await;

        let (d1, mut r1) = tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
            .await
            .unwrap()
            .unwrap();
        let (d2, mut r2) = tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d1, "stream-a");
        assert_eq!(d2, "stream-b");

        let payload_a = vec![0xAAu8; 40_000];
        let payload_b = vec![0xBBu8; 60_000];
        let pa = payload_a.clone();
        let pb = payload_b.clone();

        let w1 = tokio::spawn(async move {
            s1.write_all(&pa).await.unwrap();
            s1.flush().await.unwrap();
        });
        let w2 = tokio::spawn(async move {
            s2.write_all(&pb).await.unwrap();
            s2.flush().await.unwrap();
        });

        let mut got_a = vec![0u8; payload_a.len()];
        let mut got_b = vec![0u8; payload_b.len()];
        tokio::time::timeout(Duration::from_secs(5), r1.read_exact(&mut got_a))
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), r2.read_exact(&mut got_b))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(got_a, payload_a);
        assert_eq!(got_b, payload_b);
        tokio::time::timeout(Duration::from_secs(5), w1)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), w2)
            .await
            .unwrap()
            .unwrap();
    }

    /// Full-duplex bulk transfer on a single stream: both sides write a payload
    /// several times the credit window *at the same time* while reading the
    /// other's. Because send and receive are decoupled (Task 2), a writer
    /// blocked on credit never stalls the reader that delivers the inbound
    /// `Credit` frames — so this makes progress and does not deadlock. Under the
    /// old single-task design a slow send could wedge inbound credit here.
    #[tokio::test]
    async fn bidirectional_throughput_does_not_deadlock() {
        let (client_mux, server_mux) = mux_pair().await;

        let client_stream = client_mux.open("duplex").await;
        let (_dial, server_stream) =
            tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
                .await
                .unwrap()
                .unwrap();

        let c2s: Vec<u8> = (0..(MuxConfig::DEFAULT.receive_window_bytes as usize * 3 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let s2c: Vec<u8> = (0..(MuxConfig::DEFAULT.receive_window_bytes as usize * 3 + 456))
            .map(|i| ((i * 7) % 251) as u8)
            .collect();

        let s2c_len = s2c.len();
        let c2s_len = c2s.len();
        let c2s_expected = c2s.clone();
        let s2c_expected = s2c.clone();

        let client = tokio::spawn(duplex(client_stream, c2s, s2c_len));
        let server = tokio::spawn(duplex(server_stream, s2c, c2s_len));

        let got_on_client = tokio::time::timeout(Duration::from_secs(10), client)
            .await
            .expect("client side deadlocked")
            .unwrap();
        let got_on_server = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("server side deadlocked")
            .unwrap();

        assert_eq!(got_on_client, s2c_expected, "server->client stream intact");
        assert_eq!(got_on_server, c2s_expected, "client->server stream intact");
    }

    /// A transport that sleeps before each `send`, over a small channel — so an
    /// outbound send genuinely cannot complete before the peer's next inbound
    /// message (a `Credit` frame) would need to be processed. On localhost the
    /// old single-`select!` mux looked fine because sends completed instantly;
    /// on the real high-latency path (cell egress-proxy ↔ nginx ↔ chost) a
    /// full-duplex transfer crossing the credit window deadlocked, because the
    /// task blocked in `secure.send().await` could not process the credit that
    /// would replenish its own window. This models that latency deterministically.
    struct LatencyTransport {
        tx: tokio_mpsc::Sender<Vec<u8>>,
        rx: tokio_mpsc::Receiver<Vec<u8>>,
        delay: Duration,
    }

    struct LatencySink {
        tx: tokio_mpsc::Sender<Vec<u8>>,
        delay: Duration,
    }

    fn duplex_with_latency(cap: usize, delay: Duration) -> (LatencyTransport, LatencyTransport) {
        let (tx_a, rx_b) = tokio_mpsc::channel(cap);
        let (tx_b, rx_a) = tokio_mpsc::channel(cap);
        (
            LatencyTransport {
                tx: tx_a,
                rx: rx_a,
                delay,
            },
            LatencyTransport {
                tx: tx_b,
                rx: rx_b,
                delay,
            },
        )
    }

    #[async_trait]
    impl Transport for LatencyTransport {
        async fn send(&mut self, msg: Vec<u8>) -> anyhow::Result<()> {
            tokio::time::sleep(self.delay).await;
            self.tx.send(msg).await.map_err(|_| anyhow!("peer dropped"))
        }
        async fn recv(&mut self) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(self.rx.recv().await)
        }
        fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>) {
            let LatencyTransport { tx, rx, delay } = *self;
            (
                Box::new(LatencySink { tx, delay }),
                Box::new(ChannelSource::new(rx, None)),
            )
        }
        fn name(&self) -> &'static str {
            "mem"
        }
    }

    #[async_trait]
    impl TransportSink for LatencySink {
        async fn send(&mut self, msg: Vec<u8>) -> anyhow::Result<()> {
            tokio::time::sleep(self.delay).await;
            self.tx.send(msg).await.map_err(|_| anyhow!("peer dropped"))
        }
    }

    async fn mux_pair_latency(cap: usize, delay: Duration) -> (Mux, Mux) {
        let server = crate::keys::generate().unwrap();
        let client = crate::keys::generate().unwrap();
        let (a, b) = duplex_with_latency(cap, delay);

        let client_fut =
            SecureChannel::initiator(Box::new(a), &client.private, &server.public, &[]);
        let server_fut =
            SecureChannel::responder(Box::new(b), &server.private, &client.public, &[]);
        let (c, s) = tokio::join!(client_fut, server_fut);
        (
            Mux::start(
                c.expect("client handshake"),
                true,
                MuxConfig::DEFAULT,
                Peer::like(&MuxConfig::DEFAULT),
            ),
            Mux::start(
                s.expect("server handshake"),
                false,
                MuxConfig::DEFAULT,
                Peer::like(&MuxConfig::DEFAULT),
            ),
        )
    }

    /// Regression for the real-path head-of-line deadlock: a full-duplex echo
    /// pushing more than the initial credit each way over a *latency-injected*
    /// transport must still complete. Under the old coupled send+recv loop this
    /// wedged just past the credit window (reproduced live at ~286 KB on a
    /// 300 KB transfer); the decoupled writer/reader keeps processing inbound
    /// credit while a send is in flight, so it makes progress. Verified to
    /// deadlock (20s timeout) on the old single-`select!` loop.
    #[tokio::test]
    async fn duplex_over_credit_window_survives_transport_latency() {
        // Small channel + per-send delay: a send cannot drain before the peer's
        // credit must be handled — exactly the condition that wedged the wire.
        let (client_mux, server_mux) = mux_pair_latency(4, Duration::from_millis(2)).await;

        let client_stream = client_mux.open("duplex").await;
        let (_dial, server_stream) =
            tokio::time::timeout(Duration::from_secs(10), server_mux.accept())
                .await
                .unwrap()
                .unwrap();

        // Both payloads cross the initial credit, so both directions must have their
        // window replenished mid-transfer (the step that deadlocked).
        let c2s: Vec<u8> = (0..(MuxConfig::DEFAULT.receive_window_bytes as usize + 40_000))
            .map(|i| (i % 251) as u8)
            .collect();
        let s2c: Vec<u8> = (0..(MuxConfig::DEFAULT.receive_window_bytes as usize + 50_000))
            .map(|i| ((i * 3) % 251) as u8)
            .collect();
        let c2s_expected = c2s.clone();
        let s2c_expected = s2c.clone();
        let c2s_len = c2s.len();
        let s2c_len = s2c.len();

        let client = tokio::spawn(duplex(client_stream, c2s, s2c_len));
        let server = tokio::spawn(duplex(server_stream, s2c, c2s_len));

        let got_on_client = tokio::time::timeout(Duration::from_secs(20), client)
            .await
            .expect("client side deadlocked past the credit window")
            .unwrap();
        let got_on_server = tokio::time::timeout(Duration::from_secs(20), server)
            .await
            .expect("server side deadlocked past the credit window")
            .unwrap();

        assert_eq!(got_on_client, s2c_expected, "server->client stream intact");
        assert_eq!(got_on_server, c2s_expected, "client->server stream intact");
    }

    /// What a stream queued before [`Mux::finish`] reaches the peer over a
    /// slow link before the mux goes down; [`Mux::close`] would drop it.
    /// One end of an in-memory link whose sends can be made to fail and
    /// whose receives can be held back.
    struct HangingUp {
        tx: tokio_mpsc::Sender<Vec<u8>>,
        rx: tokio_mpsc::Receiver<Vec<u8>>,
        hung_up: Arc<AtomicBool>,
        failed: Arc<tokio::sync::Notify>,
        gate: watch::Receiver<bool>,
    }

    struct HangingUpSink {
        tx: tokio_mpsc::Sender<Vec<u8>>,
        hung_up: Arc<AtomicBool>,
        failed: Arc<tokio::sync::Notify>,
    }

    struct GatedSource {
        rx: tokio_mpsc::Receiver<Vec<u8>>,
        gate: watch::Receiver<bool>,
    }

    #[async_trait]
    impl Transport for HangingUp {
        async fn send(&mut self, msg: Vec<u8>) -> anyhow::Result<()> {
            self.tx.send(msg).await.map_err(|_| anyhow!("peer dropped"))
        }
        async fn recv(&mut self) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(self.rx.recv().await)
        }
        fn split(self: Box<Self>) -> (Box<dyn TransportSink>, Box<dyn TransportSource>) {
            let HangingUp {
                tx,
                rx,
                hung_up,
                failed,
                gate,
            } = *self;
            (
                Box::new(HangingUpSink {
                    tx,
                    hung_up,
                    failed,
                }),
                Box::new(GatedSource { rx, gate }),
            )
        }
        fn name(&self) -> &'static str {
            "mem"
        }
    }

    #[async_trait]
    impl TransportSink for HangingUpSink {
        async fn send(&mut self, msg: Vec<u8>) -> anyhow::Result<()> {
            if self.hung_up.load(Ordering::Relaxed) {
                self.failed.notify_one();
                return Err(anyhow!("transport sink closed"));
            }
            self.tx.send(msg).await.map_err(|_| anyhow!("peer dropped"))
        }
    }

    #[async_trait]
    impl TransportSource for GatedSource {
        async fn recv(&mut self) -> anyhow::Result<Option<Vec<u8>>> {
            let _ = self.gate.wait_for(|open| *open).await;
            Ok(self.rx.recv().await)
        }
    }

    /// A peer that hangs up right behind what it sent: this side's next send
    /// fails before it has read those frames, and its streams still get them
    /// before they fail.
    #[tokio::test]
    async fn frames_received_before_a_failed_send_are_delivered() {
        let server = crate::keys::generate().unwrap();
        let client = crate::keys::generate().unwrap();
        let (to_server, from_client) = tokio_mpsc::channel(1024);
        let (to_client, from_server) = tokio_mpsc::channel(1024);
        let hung_up = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(tokio::sync::Notify::new());
        let (gate_tx, gate) = watch::channel(true);
        let server_end = HangingUp {
            tx: to_client,
            rx: from_client,
            hung_up: hung_up.clone(),
            failed: failed.clone(),
            gate,
        };
        let client_end = LatencyTransport {
            tx: to_server,
            rx: from_server,
            delay: Duration::ZERO,
        };
        let (c, s) = tokio::join!(
            SecureChannel::initiator(Box::new(client_end), &client.private, &server.public, &[]),
            SecureChannel::responder(Box::new(server_end), &server.private, &client.public, &[]),
        );
        let peer = Peer::like(&MuxConfig::DEFAULT);
        let client_mux = Mux::start(c.unwrap(), true, MuxConfig::DEFAULT, peer);
        let server_mux = Mux::start(s.unwrap(), false, MuxConfig::DEFAULT, peer);
        let mut out = client_mux.open("bulk").await;
        let (_, mut inbound) = tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
            .await
            .unwrap()
            .unwrap();

        gate_tx.send_replace(false);
        let payload: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
        out.write_all(&payload).await.unwrap();
        drop(out);
        hung_up.store(true, Ordering::Relaxed);
        let _ = server_mux.open("after the hang-up").await;
        // The driver handles the failed send in the same poll as the send.
        tokio::time::timeout(Duration::from_secs(5), failed.notified())
            .await
            .expect("the send never failed");
        gate_tx.send_replace(true);
        let mut got = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), inbound.read_to_end(&mut got))
            .await
            .expect("the stream neither ended nor failed");
        assert_eq!(got.len(), payload.len(), "{read:?}");
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn finish_sends_everything_queued_before_it() {
        let (client_mux, server_mux) = mux_pair_latency(4, Duration::from_millis(2)).await;
        let mut out = client_mux.open("bulk").await;
        let (_dial, mut inbound) =
            tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
                .await
                .unwrap()
                .unwrap();
        let payload: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
        out.write_all(&payload).await.unwrap();
        client_mux.finish(None);
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(10), inbound.read_exact(&mut got))
            .await
            .expect("the queued bytes never arrived")
            .expect("the stream failed before its queued bytes arrived");
        assert_eq!(got, payload);
        tokio::time::timeout(Duration::from_secs(5), client_mux.closed())
            .await
            .expect("a finished mux must go down");
        assert_eq!(client_mux.down(), Some(Down::SaidBye));
    }

    /// A stream the peer refuses fails both ways with the peer's reason.
    #[tokio::test]
    async fn a_refused_stream_fails_both_ways_with_the_reason() {
        let (client_mux, server_mux) = mux_pair().await;
        let mut stream = client_mux.open("nowhere").await;
        let (_dial, theirs) = tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
            .await
            .unwrap()
            .unwrap();
        theirs.refuse("not_allowed: not listed".into());
        let mut buf = [0u8; 8];
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap_err();
        let refused = Refused::of(&read).expect("no reason on the read error");
        assert_eq!(refused.0, "not_allowed: not listed");
        let write = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Err(e) = stream.write_all(&[0u8; 4096]).await {
                    return e;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(Refused::of(&write), Some(refused));
    }

    /// A build from before liveness and window advertisement.
    const OLDEST: Peer = Peer {
        pongs: false,
        pings: false,
        window: None,
    };

    const FAST: MuxConfig = MuxConfig {
        keepalive_interval_ms: 100,
        dead_peer_timeout_ms: 500,
        ..MuxConfig::DEFAULT
    };

    /// A client mux over `cfg`, plus the server's raw secure channel so a
    /// test can play a peer that misbehaves at the frame level, one that
    /// announced `peer`.
    async fn mux_and_raw_peer(cfg: MuxConfig, peer: Peer) -> (Mux, SecureChannel) {
        let server = crate::keys::generate().unwrap();
        let client = crate::keys::generate().unwrap();
        let (a, b) = crate::transport::mem::duplex();
        let (c, s) = tokio::join!(
            SecureChannel::initiator(Box::new(a), &client.private, &server.public, &[]),
            SecureChannel::responder(Box::new(b), &server.private, &client.public, &[]),
        );
        (Mux::start(c.unwrap(), true, cfg, peer), s.unwrap())
    }

    async fn expect_failed(stream: &mut Stream) {
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("read on a downed mux must not hang");
        assert!(
            read.is_err(),
            "read on a downed mux must error, got {read:?}"
        );
        let write = tokio::time::timeout(Duration::from_secs(5), stream.write_all(b"late"))
            .await
            .expect("write on a downed mux must not hang");
        assert!(write.is_err(), "write on a downed mux must error");
    }

    #[tokio::test]
    async fn transport_end_fails_every_stream_on_both_sides() {
        let (client_mux, server_mux) = mux_pair().await;
        let mut client_stream = client_mux.open("idle").await;
        let (_dial, mut server_stream) =
            tokio::time::timeout(Duration::from_secs(5), server_mux.accept())
                .await
                .unwrap()
                .unwrap();

        server_mux.close();

        tokio::time::timeout(Duration::from_secs(5), client_mux.closed())
            .await
            .expect("closed() must resolve once the mux is down");
        expect_failed(&mut server_stream).await;
        expect_failed(&mut client_stream).await;
        expect_failed(&mut client_mux.open("after").await).await;
        let accept = tokio::time::timeout(Duration::from_secs(5), client_mux.accept()).await;
        assert!(
            matches!(accept, Ok(None)),
            "accept must end on a downed mux"
        );
    }

    #[tokio::test]
    async fn frozen_peer_is_declared_dead_without_ever_pinging() {
        let (mux, peer) = mux_and_raw_peer(FAST, Peer::like(&FAST)).await;
        let mut stream = mux.open("idle").await;
        // The peer neither reads nor sends, but keeps the link open.
        let started = tokio::time::Instant::now();
        expect_failed(&mut stream).await;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(mux.is_down());
        drop(peer);
    }

    /// A peer that does not announce pings moves real traffic, never pings,
    /// and idles past the timeout: it stays up.
    #[tokio::test]
    async fn peer_without_hello_is_not_timed_out() {
        let (mux, peer) = mux_and_raw_peer(FAST, OLDEST).await;
        let (mut sink, mut source) = peer.into_split();
        let echo = tokio::spawn(async move {
            while let Ok(Some(bytes)) = source.recv().await {
                if let Ok(Frame::Data { id, bytes }) = Frame::decode(&bytes) {
                    let credit = Frame::Credit {
                        id,
                        bytes: bytes.len() as u32,
                    };
                    sink.send(&credit.encode()).await.unwrap();
                    sink.send(&Frame::Data { id, bytes }.encode())
                        .await
                        .unwrap();
                }
            }
        });

        let mut stream = mux.open("echo").await;
        let mut got = [0u8; 6];
        stream.write_all(b"before").await.unwrap();
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"before");

        tokio::time::sleep(ms(FAST.dead_peer_timeout_ms) * 4).await;
        assert!(
            !mux.is_down(),
            "a peer without liveness must not be timed out"
        );
        stream.write_all(b"after!").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut got))
            .await
            .expect("echo after idling")
            .unwrap();
        assert_eq!(&got, b"after!");
        echo.abort();
    }

    /// The frames `peer` reads within `within`.
    async fn frames_within(peer: &mut SecureChannel, within: Duration) -> Vec<Frame> {
        let mut frames = Vec::new();
        let _ = tokio::time::timeout(within, async {
            while let Ok(Some(bytes)) = peer.recv().await {
                frames.push(Frame::decode(&bytes).unwrap());
            }
        })
        .await;
        frames
    }

    /// A peer that does not announce `pong` is never sent a `TimedPing`,
    /// which it could not decode.
    #[tokio::test]
    async fn a_peer_without_pong_gets_plain_pings_only() {
        let older = Peer {
            pongs: false,
            ..Peer::like(&FAST)
        };
        let (mux, mut peer) = mux_and_raw_peer(FAST, older).await;
        let frames = frames_within(&mut peer, ms(FAST.keepalive_interval_ms) * 3).await;
        assert!(frames.contains(&Frame::Ping), "{frames:?}");
        assert!(
            !frames.iter().any(|f| matches!(f, Frame::TimedPing(_))),
            "{frames:?}"
        );
        assert_eq!(mux.rtt(), None);
    }

    /// Toward a peer that announces `pong`, every ping is timed, the answer
    /// gives the round trip, and this side answers the peer's timed pings.
    #[tokio::test]
    async fn timed_pings_measure_the_round_trip() {
        let (mux, peer) = mux_and_raw_peer(FAST, Peer::like(&FAST)).await;
        let (mut sink, mut source) = peer.into_split();
        let delay = Duration::from_millis(30);
        let ping_seen = timeout_frame(&mut source, |f| matches!(f, Frame::TimedPing(_))).await;
        let Frame::TimedPing(sent) = ping_seen else {
            unreachable!()
        };
        tokio::time::sleep(delay).await;
        sink.send(&Frame::Pong(sent).encode()).await.unwrap();
        sink.send(&Frame::TimedPing(7).encode()).await.unwrap();
        let answer = timeout_frame(&mut source, |f| matches!(f, Frame::Pong(_))).await;
        assert_eq!(answer, Frame::Pong(7));
        let rtt = mux.rtt().expect("no round trip measured");
        assert!(rtt >= delay && rtt < delay * 10, "{rtt:?}");
    }

    async fn timeout_frame(
        source: &mut crate::secure::SecureReader,
        want: impl Fn(&Frame) -> bool,
    ) -> Frame {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let bytes = source.recv().await.unwrap().expect("the mux hung up");
                let frame = Frame::decode(&bytes).unwrap();
                if want(&frame) {
                    return frame;
                }
            }
        })
        .await
        .expect("the frame never came")
    }
}
