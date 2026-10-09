//! A TCP proxy that injects link faults between `culvert connect` and
//! `culvert serve`: added latency, a freeze (nothing forwarded, nothing
//! closed, like a black-holed route or a paused VM), the egress proxy's
//! silence cutoff, and FIN or RST on every live connection. Faults change at
//! runtime and apply to live connections. Dropping the proxy closes its
//! listener and every connection.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

const CHUNK: usize = 64 * 1024;
const QUEUE_CHUNKS: usize = 256;

/// The faults applied to every connection, live or future.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Faults {
    /// Added to every byte in each direction (half the added round trip).
    pub one_way_delay: Duration,
    /// Forward nothing in either direction and dial nothing upstream, but
    /// close nothing either.
    pub frozen: bool,
    /// Close (FIN both sides) a connection that carries no byte in either
    /// direction for this long, counted from its last byte or from when the
    /// cutoff was set, whichever is later.
    pub silence_cutoff: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// Both directions finished with a FIN.
    Eof,
    /// [`FaultProxy::cut`].
    Cut,
    /// [`FaultProxy::reset`].
    Reset,
    /// [`Faults::silence_cutoff`] expired.
    Silence,
    /// The upstream dial or a socket failed.
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Opened(u64),
    Closed(u64, CloseReason),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub opened: u64,
    pub live: u64,
    pub eof: u64,
    pub cut: u64,
    pub reset: u64,
    pub silence: u64,
    pub error: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Abort {
    Cut,
    Reset,
}

struct Shared {
    target: Mutex<SocketAddr>,
    faults: watch::Sender<Faults>,
    abort: watch::Sender<Abort>,
    events: broadcast::Sender<Event>,
    stats: Mutex<Stats>,
}

impl Shared {
    fn opened(&self, id: u64) {
        let mut s = self.stats.lock().unwrap();
        s.opened += 1;
        s.live += 1;
        drop(s);
        let _ = self.events.send(Event::Opened(id));
    }

    fn closed(&self, id: u64, reason: CloseReason) {
        let mut s = self.stats.lock().unwrap();
        s.live -= 1;
        *match reason {
            CloseReason::Eof => &mut s.eof,
            CloseReason::Cut => &mut s.cut,
            CloseReason::Reset => &mut s.reset,
            CloseReason::Silence => &mut s.silence,
            CloseReason::Error => &mut s.error,
        } += 1;
        drop(s);
        let _ = self.events.send(Event::Closed(id, reason));
    }
}

pub struct FaultProxy {
    addr: SocketAddr,
    shared: Arc<Shared>,
    accept: JoinHandle<()>,
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

impl FaultProxy {
    /// A pass-through proxy on an ephemeral loopback port.
    pub async fn start(target: SocketAddr) -> std::io::Result<FaultProxy> {
        FaultProxy::bind("127.0.0.1:0".parse().unwrap(), target).await
    }

    pub async fn bind(listen: SocketAddr, target: SocketAddr) -> std::io::Result<FaultProxy> {
        let listener = TcpListener::bind(listen).await?;
        let shared = Arc::new(Shared {
            target: Mutex::new(target),
            faults: watch::channel(Faults::default()).0,
            abort: watch::channel(Abort::Cut).0,
            events: broadcast::channel(1024).0,
            stats: Mutex::new(Stats::default()),
        });
        Ok(FaultProxy {
            addr: listener.local_addr()?,
            accept: tokio::spawn(accept_loop(listener, shared.clone())),
            shared,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn faults(&self) -> Faults {
        *self.shared.faults.borrow()
    }

    pub fn set_faults(&self, faults: Faults) {
        self.shared.faults.send_replace(faults);
    }

    /// Clear every fault.
    pub fn pass(&self) {
        self.set_faults(Faults::default());
    }

    pub fn set_delay(&self, one_way: Duration) {
        self.shared
            .faults
            .send_modify(|f| f.one_way_delay = one_way);
    }

    pub fn freeze(&self) {
        self.shared.faults.send_modify(|f| f.frozen = true);
    }

    /// Resume forwarding, delivering whatever the freeze held back.
    pub fn thaw(&self) {
        self.shared.faults.send_modify(|f| f.frozen = false);
    }

    pub fn set_silence_cutoff(&self, cutoff: Option<Duration>) {
        self.shared
            .faults
            .send_modify(|f| f.silence_cutoff = cutoff);
    }

    /// Close every live connection with a FIN to both ends. A connection is
    /// live from its [`Event::Opened`]; one still in the listen backlog is
    /// not, so await `Opened` before faulting a connection just dialed.
    pub fn cut(&self) {
        self.shared.abort.send_replace(Abort::Cut);
    }

    /// Reset every live connection (see [`FaultProxy::cut`]): both ends see
    /// an RST.
    pub fn reset(&self) {
        self.shared.abort.send_replace(Abort::Reset);
    }

    /// Dial `to` for connections accepted from now on.
    pub fn retarget(&self, to: SocketAddr) {
        *self.shared.target.lock().unwrap() = to;
    }

    pub fn events(&self) -> broadcast::Receiver<Event> {
        self.shared.events.subscribe()
    }

    pub fn stats(&self) -> Stats {
        *self.shared.stats.lock().unwrap()
    }
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    let mut conns = JoinSet::new();
    let mut next_id = 0u64;
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((inbound, _)) = accepted else { continue };
                next_id += 1;
                let aborts = shared.abort.subscribe();
                shared.opened(next_id);
                conns.spawn(connection(next_id, inbound, aborts, shared.clone()));
            }
            Some(_) = conns.join_next() => {}
        }
    }
}

/// When the last byte crossed the proxy, either way.
struct Activity(Mutex<Instant>);

impl Activity {
    fn touch(&self) {
        *self.0.lock().unwrap() = Instant::now();
    }

    fn last(&self) -> Instant {
        *self.0.lock().unwrap()
    }
}

async fn connection(
    id: u64,
    mut inbound: TcpStream,
    mut aborts: watch::Receiver<Abort>,
    shared: Arc<Shared>,
) {
    let _ = inbound.set_nodelay(true);
    let activity = Activity(Mutex::new(Instant::now()));

    let dialed = tokio::select! {
        r = dial(&shared) => r,
        a = aborted(&mut aborts) => Err(a),
        () = silence(shared.faults.subscribe(), &activity) => Err(CloseReason::Silence),
    };
    let mut outbound = match dialed {
        Ok(s) => s,
        Err(reason) => {
            close(&mut inbound, None, reason).await;
            shared.closed(id, reason);
            return;
        }
    };

    let reason = tokio::select! {
        r = relay(&mut inbound, &mut outbound, &shared, &activity) => r,
        a = aborted(&mut aborts) => a,
        () = silence(shared.faults.subscribe(), &activity) => CloseReason::Silence,
    };
    close(&mut inbound, Some(&mut outbound), reason).await;
    shared.closed(id, reason);
}

async fn dial(shared: &Shared) -> Result<TcpStream, CloseReason> {
    let mut faults = shared.faults.subscribe();
    thawed(&mut faults).await;
    let target = *shared.target.lock().unwrap();
    let s = TcpStream::connect(target)
        .await
        .map_err(|_| CloseReason::Error)?;
    let _ = s.set_nodelay(true);
    Ok(s)
}

async fn close(a: &mut TcpStream, b: Option<&mut TcpStream>, reason: CloseReason) {
    for s in std::iter::once(a).chain(b) {
        match reason {
            CloseReason::Reset => {
                let _ = s.set_zero_linger();
            }
            CloseReason::Cut | CloseReason::Silence => {
                let _ = s.shutdown().await;
            }
            CloseReason::Eof | CloseReason::Error => {}
        }
    }
}

async fn aborted(aborts: &mut watch::Receiver<Abort>) -> CloseReason {
    if aborts.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
    match *aborts.borrow() {
        Abort::Cut => CloseReason::Cut,
        Abort::Reset => CloseReason::Reset,
    }
}

async fn thawed(faults: &mut watch::Receiver<Faults>) {
    if faults.wait_for(|f| !f.frozen).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Resolves once the connection has been silent past the cutoff.
async fn silence(mut faults: watch::Receiver<Faults>, activity: &Activity) {
    let mut armed_at = Instant::now();
    loop {
        let cutoff = faults.borrow_and_update().silence_cutoff;
        let changed = async {
            if faults.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        match cutoff {
            None => changed.await,
            Some(cutoff) => {
                let deadline = activity.last().max(armed_at) + cutoff;
                if Instant::now() >= deadline {
                    return;
                }
                tokio::select! {
                    () = tokio::time::sleep_until(deadline) => continue,
                    () = changed => {}
                }
            }
        }
        if faults.borrow().silence_cutoff != cutoff {
            armed_at = Instant::now();
        }
    }
}

async fn relay(
    a: &mut TcpStream,
    b: &mut TcpStream,
    shared: &Shared,
    activity: &Activity,
) -> CloseReason {
    let (ar, aw) = a.split();
    let (br, bw) = b.split();
    match tokio::try_join!(
        direction(ar, bw, shared.faults.subscribe(), activity),
        direction(br, aw, shared.faults.subscribe(), activity),
    ) {
        Ok(_) => CloseReason::Eof,
        Err(_) => CloseReason::Error,
    }
}

/// Copy `r` to `w`, each chunk held for the delay in force when it was read;
/// an EOF is forwarded as a write shutdown. An empty chunk marks the EOF.
async fn direction(
    mut r: ReadHalf<'_>,
    mut w: WriteHalf<'_>,
    faults: watch::Receiver<Faults>,
    activity: &Activity,
) -> std::io::Result<()> {
    let (tx, mut rx) = mpsc::channel::<(Instant, Bytes)>(QUEUE_CHUNKS);
    let mut read_faults = faults.clone();
    let read = async move {
        loop {
            thawed(&mut read_faults).await;
            let mut buf = BytesMut::with_capacity(CHUNK);
            let n = r.read_buf(&mut buf).await?;
            if n > 0 {
                activity.touch();
            }
            let at = Instant::now() + read_faults.borrow().one_way_delay;
            if tx.send((at, buf.freeze())).await.is_err() || n == 0 {
                return Ok::<_, std::io::Error>(());
            }
        }
    };
    let mut write_faults = faults;
    let write = async move {
        while let Some((at, chunk)) = rx.recv().await {
            tokio::time::sleep_until(at).await;
            thawed(&mut write_faults).await;
            if chunk.is_empty() {
                return w.shutdown().await;
            }
            w.write_all(&chunk).await?;
        }
        Ok(())
    };
    tokio::try_join!(read, write)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio::time::timeout;

    const BOUND: Duration = Duration::from_secs(5);

    /// An upstream that hands each accepted connection to the test.
    async fn upstream() -> (SocketAddr, mpsc::UnboundedReceiver<TcpStream>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                if tx.send(s).is_err() {
                    return;
                }
            }
        });
        (addr, rx)
    }

    async fn pair(
        proxy: &FaultProxy,
        up: &mut mpsc::UnboundedReceiver<TcpStream>,
    ) -> (TcpStream, TcpStream) {
        let client = TcpStream::connect(proxy.addr()).await.unwrap();
        let server = timeout(BOUND, up.recv())
            .await
            .expect("upstream never dialed")
            .unwrap();
        (client, server)
    }

    async fn roundtrip<A, B>(from: &mut A, to: &mut B, msg: &[u8])
    where
        A: AsyncWrite + Unpin,
        B: AsyncRead + Unpin,
    {
        from.write_all(msg).await.unwrap();
        let mut got = vec![0u8; msg.len()];
        timeout(BOUND, to.read_exact(&mut got))
            .await
            .expect("bytes never arrived")
            .unwrap();
        assert_eq!(got, msg);
    }

    async fn next_close(events: &mut broadcast::Receiver<Event>) -> CloseReason {
        timeout(BOUND, async {
            loop {
                if let Event::Closed(_, reason) = events.recv().await.unwrap() {
                    return reason;
                }
            }
        })
        .await
        .expect("connection never closed")
    }

    async fn read_end(s: &mut TcpStream) -> std::io::Result<usize> {
        let mut buf = [0u8; 16];
        timeout(BOUND, s.read(&mut buf))
            .await
            .expect("socket still open")
    }

    #[tokio::test]
    async fn pass_through_forwards_both_ways_and_half_closes() {
        let (target, mut up) = upstream().await;
        let proxy = FaultProxy::start(target).await.unwrap();
        let mut events = proxy.events();
        let (mut client, mut server) = pair(&proxy, &mut up).await;
        roundtrip(&mut client, &mut server, b"up").await;
        roundtrip(&mut server, &mut client, b"down").await;

        client.shutdown().await.unwrap();
        assert_eq!(read_end(&mut server).await.unwrap(), 0);
        roundtrip(&mut server, &mut client, b"after the client's FIN").await;
        server.shutdown().await.unwrap();
        assert_eq!(read_end(&mut client).await.unwrap(), 0);
        assert_eq!(next_close(&mut events).await, CloseReason::Eof);
        assert_eq!(proxy.stats().live, 0);
    }

    #[tokio::test]
    async fn delay_adds_to_each_direction() {
        let (target, mut up) = upstream().await;
        let proxy = FaultProxy::start(target).await.unwrap();
        let (mut client, mut server) = pair(&proxy, &mut up).await;
        let one_way = Duration::from_millis(50);
        proxy.set_delay(one_way);

        let t0 = Instant::now();
        roundtrip(&mut client, &mut server, b"ping").await;
        roundtrip(&mut server, &mut client, b"pong").await;
        assert!(
            t0.elapsed() >= one_way * 2,
            "round trip took {:?}",
            t0.elapsed()
        );

        proxy.pass();
        let t0 = Instant::now();
        roundtrip(&mut client, &mut server, b"ping").await;
        roundtrip(&mut server, &mut client, b"pong").await;
        assert!(
            t0.elapsed() < one_way * 2,
            "delay outlived pass(): {:?}",
            t0.elapsed()
        );
    }

    #[tokio::test]
    async fn freeze_holds_bytes_without_closing_and_thaw_delivers_them() {
        let (target, mut up) = upstream().await;
        let proxy = FaultProxy::start(target).await.unwrap();
        let (mut client, mut server) = pair(&proxy, &mut up).await;
        roundtrip(&mut client, &mut server, b"before").await;

        proxy.freeze();
        client.write_all(b"held up").await.unwrap();
        server.write_all(b"held down").await.unwrap();
        let mut buf = [0u8; 16];
        assert!(
            timeout(Duration::from_millis(300), server.read(&mut buf))
                .await
                .is_err(),
            "a frozen link delivered bytes or closed"
        );
        assert!(
            timeout(Duration::from_millis(1), client.read(&mut buf))
                .await
                .is_err(),
            "a frozen link delivered bytes or closed"
        );

        proxy.thaw();
        let mut got = [0u8; 7];
        timeout(BOUND, server.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"held up");
        let mut got = [0u8; 9];
        timeout(BOUND, client.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"held down");
    }

    #[tokio::test]
    async fn freeze_delays_the_upstream_dial() {
        let (target, mut up) = upstream().await;
        let proxy = FaultProxy::start(target).await.unwrap();
        proxy.freeze();
        let mut client = TcpStream::connect(proxy.addr()).await.unwrap();
        client.write_all(b"queued").await.unwrap();
        assert!(timeout(Duration::from_millis(300), up.recv())
            .await
            .is_err());

        proxy.thaw();
        let mut server = timeout(BOUND, up.recv()).await.unwrap().unwrap();
        let mut got = [0u8; 6];
        timeout(BOUND, server.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"queued");
    }

    #[tokio::test]
    async fn silence_cutoff_closes_a_quiet_connection_only() {
        let (target, mut up) = upstream().await;
        let proxy = FaultProxy::start(target).await.unwrap();
        let mut events = proxy.events();
        let (mut busy_c, mut busy_s) = pair(&proxy, &mut up).await;
        let (mut quiet_c, mut quiet_s) = pair(&proxy, &mut up).await;

        let cutoff = Duration::from_millis(500);
        let t0 = Instant::now();
        proxy.set_silence_cutoff(Some(cutoff));
        let busy = async {
            for _ in 0..30 {
                roundtrip(&mut busy_c, &mut busy_s, b"tick").await;
                tokio::time::sleep(cutoff / 10).await;
            }
        };
        let quiet = async {
            assert_eq!(read_end(&mut quiet_c).await.unwrap(), 0);
            assert_eq!(read_end(&mut quiet_s).await.unwrap(), 0);
            assert!(t0.elapsed() >= cutoff, "closed after {:?}", t0.elapsed());
        };
        tokio::join!(busy, quiet);
        assert_eq!(next_close(&mut events).await, CloseReason::Silence);
        let stats = proxy.stats();
        assert_eq!((stats.silence, stats.live), (1, 1), "{stats:?}");
    }

    #[tokio::test]
    async fn cut_sends_fin_to_both_ends() {
        let (target, mut up) = upstream().await;
        let proxy = FaultProxy::start(target).await.unwrap();
        let mut events = proxy.events();
        let (mut client, mut server) = pair(&proxy, &mut up).await;
        roundtrip(&mut client, &mut server, b"hi").await;

        proxy.cut();
        assert_eq!(read_end(&mut client).await.unwrap(), 0);
        assert_eq!(read_end(&mut server).await.unwrap(), 0);
        assert_eq!(next_close(&mut events).await, CloseReason::Cut);

        let (mut client, mut server) = pair(&proxy, &mut up).await;
        roundtrip(&mut client, &mut server, b"a new connection is unaffected").await;
    }

    #[tokio::test]
    async fn reset_sends_rst_to_both_ends() {
        let (target, mut up) = upstream().await;
        let proxy = FaultProxy::start(target).await.unwrap();
        let mut events = proxy.events();
        let (mut client, mut server) = pair(&proxy, &mut up).await;
        roundtrip(&mut client, &mut server, b"hi").await;

        proxy.reset();
        for s in [&mut client, &mut server] {
            let err = read_end(s)
                .await
                .expect_err("an RST reads as an error, not EOF");
            assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
        }
        assert_eq!(next_close(&mut events).await, CloseReason::Reset);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reset_right_after_opened_reaches_every_connection() {
        let (target, _up) = upstream().await;
        let proxy = FaultProxy::start(target).await.unwrap();
        let mut events = proxy.events();
        let mut clients = Vec::new();
        for _ in 0..16 {
            clients.push(TcpStream::connect(proxy.addr()).await.unwrap());
        }
        let mut opened = 0;
        while opened < clients.len() {
            if let Event::Opened(_) = timeout(BOUND, events.recv()).await.unwrap().unwrap() {
                opened += 1;
            }
        }

        proxy.reset();
        for c in &mut clients {
            let err = read_end(c).await.expect_err("an RST reads as an error");
            assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
        }
        for _ in 0..clients.len() {
            assert_eq!(next_close(&mut events).await, CloseReason::Reset);
        }
    }

    #[tokio::test]
    async fn retarget_applies_to_new_connections() {
        let (first, mut up_first) = upstream().await;
        let (second, mut up_second) = upstream().await;
        let proxy = FaultProxy::start(first).await.unwrap();
        let (mut old_c, mut old_s) = pair(&proxy, &mut up_first).await;

        proxy.retarget(second);
        let (mut new_c, mut new_s) = pair(&proxy, &mut up_second).await;
        roundtrip(&mut new_c, &mut new_s, b"to the second").await;
        roundtrip(&mut old_c, &mut old_s, b"still the first").await;
    }

    #[tokio::test]
    async fn dropping_the_proxy_closes_every_connection() {
        let (target, mut up) = upstream().await;
        let proxy = FaultProxy::start(target).await.unwrap();
        let (mut client, mut server) = pair(&proxy, &mut up).await;
        drop(proxy);
        assert!(matches!(read_end(&mut client).await, Ok(0) | Err(_)));
        assert!(matches!(read_end(&mut server).await, Ok(0) | Err(_)));
    }
}
