//! Lifecycle events. Each transition of a session, a forward listener or a
//! forwarded stream is one JSON object on one line of stderr, every field
//! present (null where it does not apply), and, with `events.otlp.endpoint`
//! set, an OTLP log record. Diagnostic only: nothing reads them back, a line
//! that cannot be written is lost, and an export that cannot keep up drops
//! events rather than wait.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Serialize, Serializer};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::config::{ms, OtlpConfig};
use crate::hello::{self, Hello, SessionRole};
use crate::mux::Down;
use crate::proto::{self, Bye};

/// Names this event schema in every line; a change to the field set that a
/// reader could misread bumps it.
pub const SCHEMA: &str = "culvert.event.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Server,
    Client,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    SessionUp,
    SessionDown,
    ForwardBound,
    ForwardUnbound,
    /// A forward listener the server could not bind; it goes on without it.
    ForwardBindFailed,
    StreamOpen,
    StreamClosed,
}

impl Kind {
    pub const ALL: [Kind; 7] = [
        Kind::SessionUp,
        Kind::SessionDown,
        Kind::ForwardBound,
        Kind::ForwardUnbound,
        Kind::ForwardBindFailed,
        Kind::StreamOpen,
        Kind::StreamClosed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::SessionUp => "session_up",
            Kind::SessionDown => "session_down",
            Kind::ForwardBound => "forward_bound",
            Kind::ForwardUnbound => "forward_unbound",
            Kind::ForwardBindFailed => "forward_bind_failed",
            Kind::StreamOpen => "stream_open",
            Kind::StreamClosed => "stream_closed",
        }
    }
}

/// Why a session or a stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The transport ended without a reason: the peer or a hop hung up.
    PeerClosed,
    /// Nothing arrived from the peer within `mux.dead_peer_timeout_ms`.
    PingTimeout,
    DecryptError,
    /// Sending or receiving on the transport failed.
    TransportError,
    /// The server held no session to resume: it restarted, or expired it.
    SessionGone,
    /// The server expired an sse session no `/poll` resumed.
    SessionExpired,
    Refused,
    TakenOver,
    Superseded,
    HandshakeTimeout,
    HandshakeFailed,
    ProtocolMismatch,
    /// The server gave no verdict on the session in time.
    NoVerdict,
    /// The client could not set up a transport.
    SetupFailed,
    /// A forward listener could not be bound, or the forwarder failed.
    ForwardFailed,
    /// This side took the session down.
    Closed,
    /// The task running the session was dropped.
    Stopped,
    /// This side or the peer shut down (SIGTERM or SIGINT).
    Shutdown,
    /// A stream's session went down under it.
    TunnelDown,
    /// A stream's local socket failed.
    IoError,
    /// The endpoint a stream asked for could not be dialed.
    DialFailed,
    /// Dialing the endpoint a stream asked for missed `forward.dial_timeout_ms`.
    DialTimeout,
    /// A stream asked for an endpoint `--allow-dial` does not list.
    NotAllowed,
    /// A stream asked for an endpoint spec that does not parse.
    BadSpec,
}

impl Cause {
    pub const ALL: [Cause; 24] = [
        Cause::PeerClosed,
        Cause::PingTimeout,
        Cause::DecryptError,
        Cause::TransportError,
        Cause::SessionGone,
        Cause::SessionExpired,
        Cause::Refused,
        Cause::TakenOver,
        Cause::Superseded,
        Cause::HandshakeTimeout,
        Cause::HandshakeFailed,
        Cause::ProtocolMismatch,
        Cause::NoVerdict,
        Cause::SetupFailed,
        Cause::ForwardFailed,
        Cause::Closed,
        Cause::Stopped,
        Cause::Shutdown,
        Cause::TunnelDown,
        Cause::IoError,
        Cause::DialFailed,
        Cause::DialTimeout,
        Cause::NotAllowed,
        Cause::BadSpec,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Cause::PeerClosed => "peer_closed",
            Cause::PingTimeout => "ping_timeout",
            Cause::DecryptError => "decrypt_error",
            Cause::TransportError => "transport_error",
            Cause::SessionGone => "session_gone",
            Cause::SessionExpired => "session_expired",
            Cause::Refused => "refused",
            Cause::TakenOver => "taken_over",
            Cause::Superseded => "superseded",
            Cause::HandshakeTimeout => "handshake_timeout",
            Cause::HandshakeFailed => "handshake_failed",
            Cause::ProtocolMismatch => "protocol_mismatch",
            Cause::NoVerdict => "no_verdict",
            Cause::SetupFailed => "setup_failed",
            Cause::ForwardFailed => "forward_failed",
            Cause::Closed => "closed",
            Cause::Stopped => "stopped",
            Cause::Shutdown => "shutdown",
            Cause::TunnelDown => "tunnel_down",
            Cause::IoError => "io_error",
            Cause::DialFailed => "dial_failed",
            Cause::DialTimeout => "dial_timeout",
            Cause::NotAllowed => "not_allowed",
            Cause::BadSpec => "bad_spec",
        }
    }

    /// The cause named `name`.
    pub fn named(name: &str) -> Option<Cause> {
        Cause::ALL.into_iter().find(|c| c.as_str() == name)
    }

    pub fn of_bye(cause: proto::Cause) -> Cause {
        match cause {
            proto::Cause::Refused => Cause::Refused,
            proto::Cause::TakenOver => Cause::TakenOver,
            proto::Cause::Superseded => Cause::Superseded,
            proto::Cause::Shutdown => Cause::Shutdown,
            proto::Cause::Done => Cause::Closed,
        }
    }

    pub fn of_down(down: &Down) -> Cause {
        use crate::transport::LinkEnd;
        match down {
            Down::Closed | Down::SaidBye | Down::PeerBye => Cause::Closed,
            Down::PeerClosed => Cause::PeerClosed,
            Down::PeerSilent(_) => Cause::PingTimeout,
            Down::Decrypt(_) => Cause::DecryptError,
            Down::Link(LinkEnd::SessionGone) => Cause::SessionGone,
            Down::Link(LinkEnd::Expired) => Cause::SessionExpired,
            Down::Link(LinkEnd::Oversized) => Cause::TransportError,
            Down::Transport(_) => Cause::TransportError,
        }
    }

    /// The cause `e` carries, else `otherwise`.
    pub fn of_error(e: &anyhow::Error, otherwise: Cause) -> Cause {
        use crate::session::{HandshakeTimeout, NoVerdict};
        for c in e.chain() {
            if let Some(bye) = c.downcast_ref::<Bye>() {
                return Cause::of_bye(bye.cause);
            }
            if c.is::<HandshakeTimeout>() {
                return Cause::HandshakeTimeout;
            }
            if c.is::<hello::ProtocolMismatch>() {
                return Cause::ProtocolMismatch;
            }
            if c.is::<NoVerdict>() {
                return Cause::NoVerdict;
            }
            if let Some(down) = c.downcast_ref::<Down>() {
                return Cause::of_down(down);
            }
            // The link's own end, before a mux carries it. A session gone
            // there is the server hanging up mid-handshake, as a ws close.
            if let Some(&end) = c.downcast_ref::<crate::transport::LinkEnd>() {
                if end != crate::transport::LinkEnd::SessionGone {
                    return Cause::of_down(&Down::Link(end));
                }
            }
        }
        otherwise
    }

    /// The peer did not take a stream on.
    pub fn is_dial(self) -> bool {
        matches!(
            self,
            Cause::DialFailed | Cause::DialTimeout | Cause::NotAllowed | Cause::BadSpec
        )
    }

    /// An end nobody needs to look at: one side chose it.
    pub fn is_clean(self) -> bool {
        matches!(self, Cause::Closed | Cause::Stopped | Cause::Shutdown)
    }

    /// An end that points at a fault rather than at a link or a peer going
    /// away as links and peers do.
    pub fn needs_attention(self) -> bool {
        matches!(
            self,
            Cause::DecryptError
                | Cause::TransportError
                | Cause::HandshakeFailed
                | Cause::ProtocolMismatch
                | Cause::ForwardFailed
        )
    }
}

impl std::fmt::Display for Cause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Cause {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl Serialize for Kind {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// One transition. Every field is always written, null where it does not
/// apply; `bytes_out` is what this side sent toward the peer, `bytes_in`
/// what it received.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Event {
    pub ts: String,
    pub schema: &'static str,
    pub side: Side,
    pub event: Kind,
    /// The session's name, the same on both ends.
    pub session: Option<String>,
    /// The client process, the same across its reconnects.
    pub instance: Option<String>,
    pub role: Option<SessionRole>,
    /// The start of the peer's base64 public key, as in its `.pub` file.
    pub peer_key: Option<String>,
    /// The server: where the client connected from (`X-Forwarded-For` first);
    /// the client: the URL dialed.
    pub peer_addr: Option<String>,
    pub transport: Option<String>,
    pub build: &'static str,
    pub protocol: u32,
    pub peer_build: Option<String>,
    pub peer_protocol: Option<u32>,
    pub cause: Option<Cause>,
    pub reason: Option<String>,
    /// The local endpoint a forward listens on.
    pub listen: Option<String>,
    /// The endpoint a forward or stream dials.
    pub forward: Option<String>,
    pub stream: Option<u32>,
    pub bytes_out: Option<u64>,
    pub bytes_in: Option<u64>,
    /// Since the session attempt or the stream began, in milliseconds.
    pub duration_ms: Option<u64>,
    /// The latest mux ping round trip of the session, in milliseconds.
    pub rtt_ms: Option<f64>,
    #[serde(skip)]
    pub at: SystemTime,
}

impl Event {
    fn new(side: Side, event: Kind) -> Event {
        Event {
            ts: String::new(),
            schema: SCHEMA,
            side,
            event,
            session: None,
            instance: None,
            role: None,
            peer_key: None,
            peer_addr: None,
            transport: None,
            build: hello::BUILD,
            protocol: hello::PROTOCOL,
            peer_build: None,
            peer_protocol: None,
            cause: None,
            reason: None,
            listen: None,
            forward: None,
            stream: None,
            bytes_out: None,
            bytes_in: None,
            duration_ms: None,
            rtt_ms: None,
            at: UNIX_EPOCH,
        }
    }

    /// The line written to stderr, newline included.
    pub fn line(&self) -> String {
        let mut line = serde_json::to_string(self).expect("an event serializes");
        line.push('\n');
        line
    }
}

/// Where one instance's events go.
pub struct Events {
    out: Mutex<Box<dyn Write + Send>>,
    subscribers: Mutex<Vec<mpsc::UnboundedSender<Event>>>,
    otlp: Mutex<Option<mpsc::Sender<Event>>>,
    dropped: AtomicU64,
}

impl Default for Events {
    fn default() -> Events {
        Events::to(std::io::stderr())
    }
}

impl Events {
    /// Events whose lines go to `out` instead of stderr.
    pub fn to(out: impl Write + Send + 'static) -> Events {
        Events {
            out: Mutex::new(Box::new(out)),
            subscribers: Mutex::default(),
            otlp: Mutex::default(),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn emit(&self, event: Event) {
        let _ = self.out.lock().unwrap().write_all(event.line().as_bytes());
        if let Some(tx) = self.otlp.lock().unwrap().as_ref() {
            if tx.try_send(event.clone()).is_err() {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.subscribers
            .lock()
            .unwrap()
            .retain(|tx| tx.send(event.clone()).is_ok());
    }

    /// Every event emitted from now on.
    pub fn subscribe(&self) -> mpsc::UnboundedReceiver<Event> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.subscribers.lock().unwrap().push(tx);
        rx
    }

    /// Events the OTLP export had no room for.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Runs `work`, exporting every event emitted meanwhile to
    /// `cfg.endpoint`, then sends what is still held, for at most
    /// `cfg.timeout_ms`, and returns what `work` did. Without an endpoint, or
    /// with an export already running, only runs `work`.
    pub async fn exporting<T>(&self, cfg: &OtlpConfig, work: impl Future<Output = T>) -> T {
        let Some(rx) = self.start_export(cfg) else {
            return work.await;
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(ms(cfg.timeout_ms))
            .build()
            .expect("an HTTP client without a proxy or extra roots builds");
        let mut exporter = Exporter {
            cfg,
            client,
            rx,
            pending: VecDeque::new(),
            dropped: &self.dropped,
        };
        let out = tokio::select! {
            out = work => out,
            never = exporter.run() => match never {},
        };
        self.otlp.lock().unwrap().take();
        let _ = tokio::time::timeout(ms(cfg.timeout_ms), exporter.flush()).await;
        out
    }

    fn start_export(&self, cfg: &OtlpConfig) -> Option<mpsc::Receiver<Event>> {
        let mut otlp = self.otlp.lock().unwrap();
        if cfg.endpoint.is_empty() || otlp.is_some() {
            return None;
        }
        let (tx, rx) = mpsc::channel(cfg.queue_max_events as usize);
        *otlp = Some(tx);
        Some(rx)
    }
}

/// Holds at most one batch; the channel in front of it holds the rest.
struct Exporter<'a> {
    cfg: &'a OtlpConfig,
    client: reqwest::Client,
    rx: mpsc::Receiver<Event>,
    pending: VecDeque<Event>,
    dropped: &'a AtomicU64,
}

impl Exporter<'_> {
    async fn run(&mut self) -> Infallible {
        let interval = ms(self.cfg.batch_interval_ms);
        let retry_max = ms(self.cfg.retry_max_ms);
        let batch_max = self.cfg.batch_max_events as usize;
        let mut retry = interval;
        let mut failing = false;
        let mut reported_drops = 0;
        loop {
            if self.pending.is_empty() {
                match self.rx.recv().await {
                    Some(event) => self.pending.push_back(event),
                    None => return std::future::pending().await,
                }
            }
            let linger = tokio::time::sleep(interval);
            tokio::pin!(linger);
            while self.pending.len() < batch_max {
                tokio::select! {
                    event = self.rx.recv() => match event {
                        Some(event) => self.pending.push_back(event),
                        None => break,
                    },
                    () = &mut linger => break,
                }
            }
            match self.post().await {
                Ok(()) => {
                    retry = interval;
                    let dropped = self.dropped.load(Ordering::Relaxed);
                    if failing || dropped > reported_drops {
                        tracing::info!(
                            "events: exporting to {} again; {} events dropped so far",
                            self.cfg.endpoint,
                            dropped
                        );
                        failing = false;
                        reported_drops = dropped;
                    }
                }
                Err(e) => {
                    if !failing {
                        tracing::warn!(
                            "events: export to {} failed; retrying at most {retry_max:?} apart, \
                             holding up to {} events: {e}",
                            self.cfg.endpoint,
                            self.cfg.queue_max_events + self.cfg.batch_max_events
                        );
                        failing = true;
                    }
                    tokio::time::sleep(retry).await;
                    retry = (retry * 2).min(retry_max);
                }
            }
        }
    }

    /// POSTs the oldest batch held, dropping it from `pending` once taken.
    async fn post(&mut self) -> reqwest::Result<()> {
        let n = self.pending.len().min(self.cfg.batch_max_events as usize);
        let body = otlp_body(self.pending.iter().take(n));
        self.client
            .post(&self.cfg.endpoint)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await?
            .error_for_status()?;
        self.pending.drain(..n);
        Ok(())
    }

    /// Sends everything held and queued, once the sender is gone; stops at
    /// the first POST that fails.
    async fn flush(&mut self) {
        while let Ok(event) = self.rx.try_recv() {
            self.pending.push_back(event);
        }
        while !self.pending.is_empty() {
            if self.post().await.is_err() {
                return;
            }
        }
    }
}

/// An OTLP/HTTP JSON `ExportLogsServiceRequest` carrying `events`.
pub fn otlp_body<'a>(events: impl Iterator<Item = &'a Event>) -> Value {
    let records: Vec<Value> = events.map(otlp_record).collect();
    json!({
        "resourceLogs": [{
            "resource": {"attributes": [
                attr("service.name", &json!("culvert")),
                attr("service.version", &json!(env!("CARGO_PKG_VERSION"))),
                attr("culvert.build", &json!(hello::BUILD)),
            ]},
            "scopeLogs": [{
                "scope": {"name": "culvert.events", "version": SCHEMA},
                "logRecords": records,
            }],
        }],
    })
}

fn otlp_record(event: &Event) -> Value {
    let nanos = event
        .at
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_string();
    let warn = event.cause.is_some_and(|c| !c.is_clean());
    let fields = serde_json::to_value(event).expect("an event serializes");
    let attributes: Vec<Value> = fields
        .as_object()
        .expect("an event is an object")
        .iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| attr(k, v))
        .collect();
    json!({
        "timeUnixNano": nanos,
        "observedTimeUnixNano": nanos,
        "severityNumber": if warn { 13 } else { 9 },
        "severityText": if warn { "WARN" } else { "INFO" },
        "body": {"stringValue": event.event.as_str()},
        "attributes": attributes,
    })
}

fn attr(key: &str, value: &Value) -> Value {
    let value = match value {
        Value::Bool(b) => json!({"boolValue": b}),
        Value::Number(n) if n.is_u64() || n.is_i64() => json!({"intValue": n.to_string()}),
        Value::Number(n) => json!({"doubleValue": n}),
        Value::String(s) => json!({"stringValue": s}),
        other => json!({"stringValue": other.to_string()}),
    };
    json!({"key": key, "value": value})
}

/// The fields every event of one session shares, and where they go.
#[derive(Clone)]
pub struct Scope {
    sink: Arc<Events>,
    template: Event,
}

impl Scope {
    pub fn new(sink: &Arc<Events>, side: Side) -> Scope {
        Scope {
            sink: sink.clone(),
            template: Event::new(side, Kind::SessionUp),
        }
    }

    /// Emits `kind` with this scope's fields, as `fill` amends them.
    pub fn emit(&self, kind: Kind, fill: impl FnOnce(&mut Event)) -> Event {
        let mut event = self.template.clone();
        event.event = kind;
        fill(&mut event);
        event.at = SystemTime::now();
        event.ts = rfc3339(event.at);
        self.sink.emit(event.clone());
        event
    }

    pub fn side(&self) -> Side {
        self.template.side
    }

    pub fn session(&self) -> Option<&str> {
        self.template.session.as_deref()
    }
}

/// One session attempt, from its transport to its end: exactly one
/// `session_down`, which a lifecycle dropped unended emits as `stopped`.
pub struct Lifecycle {
    scope: Scope,
    started: Instant,
    up: bool,
    ended: bool,
}

impl Lifecycle {
    pub fn new(
        sink: &Arc<Events>,
        side: Side,
        transport: Option<&str>,
        peer_addr: Option<&str>,
    ) -> Lifecycle {
        let mut scope = Scope::new(sink, side);
        scope.template.transport = transport.map(str::to_string);
        scope.template.peer_addr = peer_addr.map(str::to_string);
        Lifecycle {
            scope,
            started: Instant::now(),
            up: false,
            ended: false,
        }
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    pub fn set_instance(&mut self, instance: Option<String>) {
        self.scope.template.instance = instance;
    }

    /// The handshake authenticated `peer_key`; `session` names the session.
    pub fn authenticated(&mut self, session: &str, peer_key: &[u8]) {
        self.scope.template.session = Some(session.to_string());
        self.scope.template.peer_key = Some(crate::keys::fingerprint(peer_key));
    }

    /// What the peer said about itself.
    pub fn peer(&mut self, peer: &Hello) {
        let t = &mut self.scope.template;
        if let Some(record) = &peer.record {
            t.peer_build = Some(record.build.clone());
            t.peer_protocol = Some(record.protocol);
        }
        if self.scope.template.side == Side::Server {
            let ask = peer.ask();
            self.scope.template.role = Some(ask.role);
            self.scope.template.instance = ask.instance;
        }
    }

    pub fn set_role(&mut self, role: SessionRole) {
        self.scope.template.role = Some(role);
    }

    pub fn up(&mut self) -> Event {
        self.up = true;
        let duration = self.elapsed();
        self.scope.emit(Kind::SessionUp, |e| {
            e.duration_ms = Some(duration.as_millis() as u64)
        })
    }

    pub fn is_up(&self) -> bool {
        self.up
    }

    /// Ends the attempt for `cause`; `moved` and `rtt` are the session's
    /// totals, if it got that far.
    pub fn down(
        mut self,
        cause: Cause,
        reason: Option<String>,
        moved: Option<(u64, u64)>,
        rtt: Option<Duration>,
    ) -> Event {
        self.ended = true;
        self.emit_down(cause, reason, moved, rtt)
    }

    fn emit_down(
        &self,
        cause: Cause,
        reason: Option<String>,
        moved: Option<(u64, u64)>,
        rtt: Option<Duration>,
    ) -> Event {
        let duration = self.elapsed();
        self.scope.emit(Kind::SessionDown, |e| {
            e.cause = Some(cause);
            e.reason = reason;
            e.bytes_out = moved.map(|m| m.0);
            e.bytes_in = moved.map(|m| m.1);
            e.duration_ms = Some(duration.as_millis() as u64);
            e.rtt_ms = rtt.map(millis);
        })
    }
}

impl Drop for Lifecycle {
    fn drop(&mut self) {
        if !self.ended {
            self.emit_down(Cause::Stopped, None, None, None);
        }
    }
}

/// `d` in milliseconds, to the microsecond.
pub fn millis(d: Duration) -> f64 {
    d.as_micros() as f64 / 1000.0
}

/// `t` as RFC 3339 in UTC, to the millisecond.
pub fn rfc3339(t: SystemTime) -> String {
    let since = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since.as_secs();
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3_600,
        rem / 60 % 60,
        rem % 60,
        since.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_formats_utc_to_the_millisecond() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let t = UNIX_EPOCH + Duration::from_millis(1_791_545_045_123);
        assert_eq!(rfc3339(t), "2026-10-09T11:24:05.123Z");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(rfc3339(leap), "2000-02-29T00:00:00.000Z");
    }

    /// Every field is on every line, so a reader sees one field set.
    #[test]
    fn every_field_is_written_even_when_null() {
        let line = Event::new(Side::Client, Kind::StreamOpen).line();
        assert!(line.ends_with('\n') && !line[..line.len() - 1].contains('\n'));
        let v: Value = serde_json::from_str(&line).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "ts",
                "schema",
                "side",
                "event",
                "session",
                "instance",
                "role",
                "peer_key",
                "peer_addr",
                "transport",
                "build",
                "protocol",
                "peer_build",
                "peer_protocol",
                "cause",
                "reason",
                "listen",
                "forward",
                "stream",
                "bytes_out",
                "bytes_in",
                "duration_ms",
                "rtt_ms"
            ]
        );
        assert_eq!(v["event"], "stream_open");
        assert_eq!(v["side"], "client");
        assert_eq!(v["schema"], SCHEMA);
    }

    /// The names a reader matches on: the JSON line, the OTLP record and
    /// the log line all spell each the same, and no two share one.
    #[test]
    fn every_name_is_its_serialization_and_unique() {
        let names: Vec<&str> = Cause::ALL
            .iter()
            .map(|c| c.as_str())
            .chain(Kind::ALL.iter().map(|k| k.as_str()))
            .collect();
        for (i, name) in names.iter().enumerate() {
            assert!(
                name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{name}"
            );
            assert!(!names[..i].contains(name), "{name} twice");
        }
        for c in Cause::ALL {
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
            assert_eq!(c.to_string(), c.as_str());
        }
        for k in Kind::ALL {
            assert_eq!(serde_json::to_value(k).unwrap(), k.as_str());
        }
        assert_eq!(Cause::SessionExpired.as_str(), "session_expired");
        assert_eq!(Kind::StreamClosed.as_str(), "stream_closed");
    }

    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from_raw_os_error(28))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from_raw_os_error(28))
        }
    }

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl Write for Lines {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Each event is one line on the writer; one that cannot take it loses
    /// the line, and the event still reaches its subscribers.
    #[test]
    fn a_line_goes_to_the_writer_and_a_failed_write_is_lost() {
        let lines = Lines::default();
        let events = Arc::new(Events::to(lines.clone()));
        Scope::new(&events, Side::Server).emit(Kind::ForwardBound, |_| {});
        let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        let v: Value = serde_json::from_str(text.strip_suffix('\n').unwrap()).unwrap();
        assert_eq!(v["event"], "forward_bound");

        let events = Arc::new(Events::to(Broken));
        let mut rx = events.subscribe();
        let life = Lifecycle::new(&events, Side::Client, None, None);
        life.scope().emit(Kind::SessionUp, |_| {});
        drop(life);
        assert_eq!(rx.try_recv().unwrap().event, Kind::SessionUp);
        assert_eq!(rx.try_recv().unwrap().cause, Some(Cause::Stopped));
    }

    #[test]
    fn every_way_down_has_its_cause() {
        use crate::transport::LinkEnd;
        for (down, cause) in [
            (Down::PeerClosed, Cause::PeerClosed),
            (
                Down::PeerSilent(Duration::from_secs(12)),
                Cause::PingTimeout,
            ),
            (Down::Decrypt("x".into()), Cause::DecryptError),
            (Down::Transport("x".into()), Cause::TransportError),
            (Down::Link(LinkEnd::SessionGone), Cause::SessionGone),
            (Down::Link(LinkEnd::Expired), Cause::SessionExpired),
            (Down::Link(LinkEnd::Oversized), Cause::TransportError),
            (Down::Closed, Cause::Closed),
        ] {
            assert_eq!(Cause::of_down(&down), cause);
            let e = anyhow::Error::new(down).context("outer");
            assert_eq!(Cause::of_error(&e, Cause::HandshakeFailed), cause);
        }
        for (end, cause) in [
            (LinkEnd::Oversized, Cause::TransportError),
            (LinkEnd::Expired, Cause::SessionExpired),
            (LinkEnd::SessionGone, Cause::HandshakeFailed),
        ] {
            let e = anyhow::Error::new(end).context("noise handshake");
            assert_eq!(Cause::of_error(&e, Cause::HandshakeFailed), cause, "{end}");
        }
        let other = anyhow::anyhow!("something else");
        assert_eq!(
            Cause::of_error(&other, Cause::ForwardFailed),
            Cause::ForwardFailed
        );
    }

    #[test]
    fn otlp_records_carry_the_set_fields_as_typed_attributes() {
        let mut e = Event::new(Side::Server, Kind::SessionDown);
        e.cause = Some(Cause::PingTimeout);
        e.bytes_out = Some(7);
        e.rtt_ms = Some(1.5);
        e.at = UNIX_EPOCH + Duration::from_secs(2);
        let body = otlp_body([&e].into_iter());
        let record = &body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        assert_eq!(record["timeUnixNano"], "2000000000");
        assert_eq!(record["severityText"], "WARN");
        assert_eq!(record["body"]["stringValue"], "session_down");
        let attrs = record["attributes"].as_array().unwrap();
        let get = |k: &str| {
            attrs
                .iter()
                .find(|a| a["key"] == k)
                .map(|a| a["value"].clone())
        };
        assert_eq!(get("cause").unwrap()["stringValue"], "ping_timeout");
        assert_eq!(get("bytes_out").unwrap()["intValue"], "7");
        assert_eq!(get("rtt_ms").unwrap()["doubleValue"], 1.5);
        assert!(get("session").is_none(), "null fields are left out");
    }
}
