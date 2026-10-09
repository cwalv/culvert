//! Every networking constant, in one typed config. The compiled-in defaults
//! are the shipped behaviour; a TOML file passed with `--config` overrides any
//! subset of keys. Values are plain numbers whose unit is in the key name.

use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The `#:schema` target of `culvert config defaults`: a file written next to
/// the config by the same binary's `culvert config schema`, so editors check
/// against exactly the keys that binary accepts.
pub const SCHEMA_FILE: &str = "culvert-config.schema.json";

/// The egress proxy finalizes a connection silent this long; a keepalive at
/// or above it is reported as a warning.
const PROXY_SILENCE_CUTOFF_MS: u64 = 10_000;

/// Largest mux `Data` payload that still fits one Noise message.
pub const MAX_CHUNK_LIMIT: u32 =
    (crate::secure::MAX_PLAINTEXT - crate::proto::DATA_FRAME_OVERHEAD) as u32;

/// The smallest peer message limit that still admits every message: one Noise
/// message, in a reliable segment on sse.
const MIN_MESSAGE_BYTES: usize =
    crate::secure::NOISE_MSG_MAX + crate::transport::reliable::SEGMENT_OVERHEAD;

/// Schema key carrying the constraint a value has against the peer's config.
const PEER_COUPLED: &str = "x-culvert-peer-coupled";

/// culvert tuning. Every key is optional; an omitted key keeps its default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[schemars(title = "culvert config")]
pub struct Config {
    pub transport: TransportConfig,
    pub reliable: ReliableConfig,
    pub mux: MuxConfig,
    pub session: SessionConfig,
    pub reconnect: ReconnectConfig,
    pub forward: ForwardConfig,
    pub telemetry: TelemetryConfig,
    pub events: EventsConfig,
    pub control: ControlConfig,
}

/// The two link transports between client and server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TransportConfig {
    /// Client only: deadline for setting up one transport, in milliseconds:
    /// for ws the TCP connect, proxy `CONNECT`, TLS and WebSocket upgrade
    /// together; for sse each `/poll` until its response headers, including
    /// the redials that resume a session. `--transport auto` falls back to
    /// sse once ws misses it.
    pub setup_timeout_ms: u64,
    /// Largest message accepted from the peer, in bytes: one WebSocket
    /// message, one `/push` body, or the segment one sse event carries
    /// (base64, so the event may be a third longer). Enforced before the
    /// peer authenticates. Must hold one Noise message and its framing.
    pub max_message_bytes: u32,
    /// Set `TCP_NODELAY` on the link's sockets: the ws client's socket (and
    /// its proxy `CONNECT`), the sse client's HTTP connections and every
    /// socket the server accepts. Without it a small frame written behind
    /// another waits for the peer's delayed ACK (~40 ms).
    pub tcp_nodelay: bool,
    pub ws: WsConfig,
    pub sse: SseConfig,
}

/// The WebSocket transport (`/ws`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct WsConfig {
    /// Client only: period of the WebSocket `Ping` the client sends, in
    /// milliseconds. Keeps the down direction busy under the egress proxy's
    /// ~10 s silence cutoff even when the server sends no mux ping.
    pub ping_interval_ms: u64,
    /// How long a socket outlives its transport handle to flush queued
    /// messages and send a Close, in milliseconds.
    pub close_grace_ms: u64,
    /// Capacity of the in-process message queues between the socket pumps
    /// and the session, in messages.
    pub channel_capacity: u32,
    /// Client only: the most bytes of HTTP `CONNECT` response headers accepted
    /// from the egress proxy before the tunnel attempt fails.
    pub proxy_connect_max_header_bytes: u32,
}

impl WsConfig {
    pub const DEFAULT: WsConfig = WsConfig {
        ping_interval_ms: 4_000,
        close_grace_ms: 2_000,
        channel_capacity: 64,
        proxy_connect_max_header_bytes: 8_192,
    };
}

/// The SSE-down / POST-up transport (`/poll` + `/push`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SseConfig {
    /// Server only: period of the `: ka` keepalive comment on an otherwise
    /// idle `/poll` stream, in milliseconds. Must stay under the egress
    /// proxy's ~10 s silence cutoff.
    pub keepalive_interval_ms: u64,
    /// Server only: how many `/poll` sessions may wait for their peer to
    /// authenticate at once; a `/poll` that would start one more gets `503`.
    /// Each lasts at most `session.handshake_timeout_ms` unauthenticated.
    pub max_unauthenticated_sessions: u32,
    /// Client only: how long to wait before posting a `/push` again that
    /// the server refused with `503` (its queue of inbound segments for the
    /// session is full), in milliseconds. The link stays up meanwhile.
    pub push_retry_ms: u64,
    /// Per-stream receive window advertised for a session over sse, in
    /// place of `mux.receive_window_bytes`, in bytes. A larger one lets
    /// parallel downloads overrun the server's `/push` queue while the
    /// client is busy posting, and each refused `/push` resets the link.
    #[schemars(extend("x-culvert-peer-coupled" = "the peer's reliable.max_unacked_bytes must hold at least one window per saturated stream (67108864 on a peer with defaults), or saturated streams on a slow link hard-close the session"))]
    pub receive_window_bytes: u32,
}

impl SseConfig {
    pub const DEFAULT: SseConfig = SseConfig {
        keepalive_interval_ms: 8_000,
        max_unauthenticated_sessions: 32,
        push_retry_ms: 10,
        receive_window_bytes: 256 * 1024,
    };
}

/// The reliable-delivery layer under the SSE transport: sequence numbers,
/// acks, the resend buffer and resume.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ReliableConfig {
    /// Cap on each side's sent-but-unacked resend buffer, in bytes. Reaching
    /// it hard-closes the session. Every open stream can legitimately keep a
    /// full window of the peer's `transport.sse.receive_window_bytes`
    /// unacked on a slow link, so it must hold at least one window and
    /// should hold several.
    #[schemars(extend("x-culvert-peer-coupled" = "must hold at least one of the peer's transport.sse.receive_window_bytes windows per saturated stream (262144 on a peer with defaults), or saturated streams on a slow link hard-close the session"))]
    pub max_unacked_bytes: u64,
    /// How long a standalone ack may wait so a burst coalesces into one ack,
    /// in milliseconds.
    pub ack_flush_ms: u64,
    /// Capacity of the in-process queues between the link pumps and the
    /// session, in messages.
    pub channel_capacity: u32,
    /// Client only: first delay before re-dialing a dropped `/poll`, in
    /// milliseconds; doubles per failed attempt.
    pub redial_backoff_initial_ms: u64,
    /// Client only: cap on the `/poll` re-dial delay, in milliseconds.
    #[schemars(extend("x-culvert-peer-coupled" = "must stay below the server's reliable.session_grace_ms (30000 on a server with defaults), or a redial after a drop finds the session gone"))]
    pub redial_backoff_max_ms: u64,
    /// Server only: how long a finished session may keep flushing its last
    /// messages down the `/poll` stream, in milliseconds.
    pub final_flush_ms: u64,
    /// Server only: how long a session outlives its last `/poll` without a
    /// resume before it is torn down, in milliseconds.
    #[schemars(extend("x-culvert-peer-coupled" = "must exceed the client's reliable.redial_backoff_max_ms (5000 on a client with defaults), or a client redialing after a drop finds its session gone"))]
    pub session_grace_ms: u64,
}

impl ReliableConfig {
    pub const DEFAULT: ReliableConfig = ReliableConfig {
        max_unacked_bytes: 64 * 1024 * 1024,
        ack_flush_ms: 5,
        channel_capacity: 64,
        redial_backoff_initial_ms: 100,
        redial_backoff_max_ms: 5_000,
        final_flush_ms: 5_000,
        session_grace_ms: 30_000,
    };
}

/// The stream multiplexer: liveness and per-stream flow control.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct MuxConfig {
    /// Period of the mux `Ping` this side sends, in milliseconds. On an idle
    /// tunnel these pings are all that resets the peer's dead-peer deadline.
    /// Must stay under the egress proxy's ~10 s silence cutoff.
    #[schemars(extend("x-culvert-peer-coupled" = "must stay below half the peer's mux.dead_peer_timeout_ms (12000 on a peer with defaults), or the peer declares this side dead while idle"))]
    pub keepalive_interval_ms: u64,
    /// How long a peer that announced pings in its handshake may stay silent
    /// before the tunnel is declared dead, in milliseconds. Must also exceed
    /// twice this side's `mux.keepalive_interval_ms`.
    #[schemars(extend("x-culvert-peer-coupled" = "must exceed twice the peer's mux.keepalive_interval_ms (4000 on a peer with defaults), or an idle peer is declared dead"))]
    pub dead_peer_timeout_ms: u64,
    /// Largest payload of one `Data` frame this side sends, in bytes. The
    /// peer accepts any size that fits one Noise message.
    pub max_chunk_bytes: u32,
    /// Per-stream receive window this side advertises in its handshake, in
    /// bytes: the peer sends a stream at most this much ahead of what this
    /// side has consumed, and a stream sent more is failed. Bounds what one
    /// stream buffers here and what one stream moves per round trip.
    #[schemars(extend("x-culvert-peer-coupled" = "the peer sends each stream up to this far ahead and may queue that much per stream in memory"))]
    pub receive_window_bytes: u32,
    /// Credit is returned to the peer once this many bytes of a stream are
    /// consumed, or as soon as more than half the window is outstanding,
    /// in bytes. Smaller sends more `Credit` frames; a value at or above
    /// half the window leaves only the half-window rule.
    pub credit_batch_bytes: u32,
    /// Send window per stream toward a peer whose handshake advertises no
    /// receive window (a build from before advertising), in bytes. Such a
    /// peer buffers whatever arrives and returns credit on every read.
    #[schemars(extend("x-culvert-peer-coupled" = "an older peer buffers up to this much per stream in memory, unbounded on its side"))]
    pub unadvertised_window_bytes: u32,
    /// Most of one stream's outgoing data queued here ahead of the
    /// transport, in bytes; at least `mux.max_chunk_bytes`. Every frame of
    /// the session, a new stream's `Open` included, waits behind this much
    /// per busy stream on a link slower than the sender.
    pub send_queue_bytes: u32,
}

impl MuxConfig {
    pub const DEFAULT: MuxConfig = MuxConfig {
        keepalive_interval_ms: 4_000,
        dead_peer_timeout_ms: 12_000,
        max_chunk_bytes: 16 * 1024,
        receive_window_bytes: 2 * 1024 * 1024,
        credit_batch_bytes: 3 * 16 * 1024,
        unadvertised_window_bytes: 256 * 1024,
        send_queue_bytes: 2 * 16 * 1024,
    };
}

/// One authenticated session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SessionConfig {
    /// Deadline for the Noise handshake, in milliseconds; a client then
    /// waits as long again for the server's verdict on the session.
    pub handshake_timeout_ms: u64,
    /// How long a replaced or refused session gets to tell its client why,
    /// in milliseconds. A client whose session replaced another's also
    /// waits up to this long for a forward address still in use to come
    /// free (see `forward.bind_retry_ms`).
    pub takeover_timeout_ms: u64,
    /// Client only: when another main session for the key is live, end it
    /// rather than be refused (`connect --take-over`). A client that is
    /// itself taken over stops asking.
    pub take_over: bool,
    /// How often a refusal is logged while refusals repeat, in milliseconds:
    /// on the server per live session, on a client across its retries. The
    /// first is always logged.
    pub refusal_log_interval_ms: u64,
    /// On SIGTERM or SIGINT, how long forwarded connections still open get
    /// to finish before each session ends, in milliseconds. New local
    /// connections are refused from the signal on.
    pub shutdown_drain_ms: u64,
    /// On SIGTERM or SIGINT, how long each session then gets to put what it
    /// has queued and its `Bye` on the wire, in milliseconds.
    pub shutdown_flush_ms: u64,
}

impl SessionConfig {
    pub const DEFAULT: SessionConfig = SessionConfig {
        handshake_timeout_ms: 10_000,
        takeover_timeout_ms: 5_000,
        take_over: false,
        refusal_log_interval_ms: 60_000,
        shutdown_drain_ms: 5_000,
        shutdown_flush_ms: 2_000,
    };
}

/// Client only: the `connect` loop that dials a fresh session when one ends.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ReconnectConfig {
    /// Dial a new session whenever one ends; `false` makes `connect` exit
    /// after its first session.
    pub enabled: bool,
    /// First delay before redialing, in milliseconds; doubles per failure.
    pub backoff_initial_ms: u64,
    /// Cap on the redial delay, in milliseconds.
    pub backoff_max_ms: u64,
    /// A session that lived at least this long resets the delay to
    /// `reconnect.backoff_initial_ms`, in milliseconds.
    pub backoff_reset_after_ms: u64,
    /// Delay before redialing after another client took this one's session
    /// over, in milliseconds. Long, so a bumped client does not fight back.
    pub bumped_backoff_ms: u64,
}

impl ReconnectConfig {
    pub const DEFAULT: ReconnectConfig = ReconnectConfig {
        enabled: true,
        backoff_initial_ms: 500,
        backoff_max_ms: 30_000,
        backoff_reset_after_ms: 10_000,
        bumped_backoff_ms: 300_000,
    };
}

/// The socket forwarder.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ForwardConfig {
    /// Set `TCP_NODELAY` on forwarded `tcp:` sockets, both those a forward
    /// listener accepts and those dialed for the peer.
    pub tcp_nodelay: bool,
    /// Size of each of the two buffers a forwarded connection copies
    /// through, one per direction, in bytes: the most read from a local
    /// socket, or handed to it, at once.
    pub copy_buffer_bytes: u32,
    /// Deadline for dialing a forward's target for the peer, in
    /// milliseconds; a dial that misses it fails the stream with
    /// `dial_timeout`, which the peer is told.
    pub dial_timeout_ms: u64,
    /// How long a connection accepted on a forward listener while no session
    /// is up (a reconnect in progress) waits for one, in milliseconds, before
    /// it is closed.
    pub session_wait_ms: u64,
    /// Client only: once its session has replaced another (a take-over, on
    /// this host perhaps), how often a forward whose address is still in use
    /// is bound again, in milliseconds, for up to
    /// `session.takeover_timeout_ms`.
    pub bind_retry_ms: u64,
    /// Most bytes a forwarded connection may send before the peer's first
    /// reply and still start over on the next session, should the peer
    /// refuse it because it is shutting down; one that sent more is closed
    /// instead. `0` closes every such connection.
    pub replay_bytes: u32,
    /// Once a session goes down, how long each of its forwarded connections
    /// still gets to hand its local socket what the peer sent before (up to
    /// the peer's EOF), in milliseconds, before it is closed. A peer that
    /// ends a session sends its `Bye` behind its last bytes.
    pub down_drain_ms: u64,
    pub probe: ProbeConfig,
}

/// Idle-gated dial-check: a forward with no live connection for a while asks
/// the peer to dial its target and report reachability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeConfig {
    /// Run the probe for each `--forward`.
    pub enabled: bool,
    /// A forward counts as idle once it has had no open connection and no
    /// activity for this long, in milliseconds.
    pub idle_ms: u64,
    /// How often each forward checks whether to probe, in milliseconds.
    pub interval_ms: u64,
    /// How long a probe waits for the peer's answer, in milliseconds.
    pub timeout_ms: u64,
}

impl ProbeConfig {
    pub const DEFAULT: ProbeConfig = ProbeConfig {
        enabled: true,
        idle_ms: 60_000,
        interval_ms: 20_000,
        timeout_ms: 10_000,
    };
}

/// The periodic per-forward telemetry log line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetryConfig {
    /// Log per-forward counters periodically.
    pub enabled: bool,
    /// Period of the telemetry log line, in milliseconds.
    pub interval_ms: u64,
}

impl TelemetryConfig {
    pub const DEFAULT: TelemetryConfig = TelemetryConfig {
        enabled: true,
        interval_ms: 60_000,
    };
}

/// The control socket of a running `serve` or `connect`, on which `culvert
/// stdio` asks for one stream over the live session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ControlConfig {
    /// Path of the control socket; empty opens none. Created mode 0770
    /// whatever the umask, owned by `control.group`, and removed when the
    /// process stops. Whoever can connect to it reaches every endpoint the
    /// peer's `--allow-dial` lists. `culvert stdio --config` reads it too.
    pub socket: String,
    /// Group given the control socket, by name or number; empty keeps the
    /// process's own group. The process must be a member of it.
    pub group: String,
    /// How long a caller gets to send its request after connecting, in
    /// milliseconds.
    pub request_timeout_ms: u64,
}

impl ControlConfig {
    pub const DEFAULT: ControlConfig = ControlConfig {
        socket: String::new(),
        group: String::new(),
        request_timeout_ms: 10_000,
    };
}

/// Lifecycle events: each session, forward and stream transition is one
/// JSON line on stderr, always, and with `events.otlp.endpoint` set also an
/// OTLP log record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct EventsConfig {
    pub otlp: OtlpConfig,
}

impl EventsConfig {
    pub const DEFAULT: EventsConfig = EventsConfig {
        otlp: OtlpConfig::DEFAULT,
    };
}

/// Export of the events as OTLP/HTTP JSON log records. Diagnostic only: a
/// slow or absent collector costs dropped events, never tunnel traffic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct OtlpConfig {
    /// OTLP/HTTP logs URL the events are POSTed to, e.g.
    /// `http://127.0.0.1:4318/v1/logs`; empty disables the export. Dialed
    /// directly, never through `https_proxy`/`http_proxy`. Through this
    /// side's own forward, each POST opens a forwarded stream whose events
    /// are exported in turn, and while the collector is down each retry is a
    /// failed dial on the peer: prefer a collector this side reaches
    /// directly.
    pub endpoint: String,
    /// Deadline for one POST, in milliseconds; also how long an exiting
    /// `serve` or `connect` spends sending the events still held.
    pub timeout_ms: u64,
    /// How long an event may wait for others to share its POST, in
    /// milliseconds; also the first retry delay after a failed POST.
    pub batch_interval_ms: u64,
    /// Longest delay between retries of a failed POST, in milliseconds; each
    /// retry waits twice as long as the one before, from
    /// `events.otlp.batch_interval_ms` up to this.
    pub retry_max_ms: u64,
    /// Most events in one POST.
    pub batch_max_events: u32,
    /// Most events queued for export beside the batch being sent or retried
    /// (up to `events.otlp.batch_max_events` more); beyond it new events are
    /// dropped and counted, so a collector that is slow or down never holds
    /// up a session.
    pub queue_max_events: u32,
}

impl OtlpConfig {
    pub const DEFAULT: OtlpConfig = OtlpConfig {
        endpoint: String::new(),
        timeout_ms: 5_000,
        batch_interval_ms: 1_000,
        retry_max_ms: 60_000,
        batch_max_events: 100,
        queue_max_events: 1_000,
    };
}

macro_rules! default_from_const {
    ($($t:ty),*) => {$(
        impl Default for $t {
            fn default() -> Self {
                Self::DEFAULT
            }
        }
    )*};
}

default_from_const!(
    Config,
    TransportConfig,
    WsConfig,
    SseConfig,
    ReliableConfig,
    MuxConfig,
    SessionConfig,
    ReconnectConfig,
    ForwardConfig,
    ProbeConfig,
    TelemetryConfig,
    EventsConfig,
    OtlpConfig,
    ControlConfig
);

impl TransportConfig {
    pub const DEFAULT: TransportConfig = TransportConfig {
        setup_timeout_ms: 10_000,
        max_message_bytes: 128 * 1024,
        tcp_nodelay: true,
        ws: WsConfig::DEFAULT,
        sse: SseConfig::DEFAULT,
    };
}

impl ForwardConfig {
    pub const DEFAULT: ForwardConfig = ForwardConfig {
        tcp_nodelay: true,
        copy_buffer_bytes: 64 * 1024,
        dial_timeout_ms: 10_000,
        session_wait_ms: 30_000,
        bind_retry_ms: 50,
        replay_bytes: 64 * 1024,
        down_drain_ms: 2_000,
        probe: ProbeConfig::DEFAULT,
    };
}

impl Config {
    pub const DEFAULT: Config = Config {
        transport: TransportConfig::DEFAULT,
        reliable: ReliableConfig::DEFAULT,
        mux: MuxConfig::DEFAULT,
        session: SessionConfig::DEFAULT,
        reconnect: ReconnectConfig::DEFAULT,
        forward: ForwardConfig::DEFAULT,
        telemetry: TelemetryConfig::DEFAULT,
        events: EventsConfig::DEFAULT,
        control: ControlConfig::DEFAULT,
    };

    /// The defaults, or `path` layered over them, validated. Warnings are
    /// logged.
    pub fn load(path: Option<&Path>) -> Result<Config> {
        let Some(path) = path else {
            return Ok(Config::default());
        };
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let context = || format!("config {}", path.display());
        let cfg = Config::parse(&text).with_context(context)?;
        for warning in cfg.validate().with_context(context)? {
            tracing::warn!("config {}: {warning}", path.display());
        }
        Ok(cfg)
    }

    /// Parse TOML over the defaults, naming the offending key path on error.
    /// Does not run the semantic checks of [`Config::validate`].
    pub fn parse(text: &str) -> Result<Config> {
        let de = toml::de::Deserializer::parse(text).map_err(|e| anyhow::anyhow!("{e}"))?;
        serde_path_to_error::deserialize(de).map_err(|e| {
            let path = e.path().to_string();
            let inner = e.into_inner().message().to_string();
            anyhow::anyhow!("{path}: {inner}")
        })
    }

    /// Checks no single type can express. Every violation is an error naming
    /// its key paths; the `Ok` value lists warnings.
    pub fn validate(&self) -> Result<Vec<String>> {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        let mut positive = |key: &str, value: u64| {
            if value == 0 {
                errors.push(format!("{key} must be greater than 0"));
            }
        };
        let tr = &self.transport;
        let ws = &tr.ws;
        let rel = &self.reliable;
        let mux = &self.mux;
        let rc = &self.reconnect;
        let probe = &self.forward.probe;
        positive("transport.setup_timeout_ms", tr.setup_timeout_ms);
        positive(
            "control.request_timeout_ms",
            self.control.request_timeout_ms,
        );
        positive(
            "transport.sse.max_unauthenticated_sessions",
            tr.sse.max_unauthenticated_sessions.into(),
        );
        positive("transport.ws.ping_interval_ms", ws.ping_interval_ms);
        positive("transport.ws.channel_capacity", ws.channel_capacity.into());
        positive(
            "transport.ws.proxy_connect_max_header_bytes",
            ws.proxy_connect_max_header_bytes.into(),
        );
        positive(
            "transport.sse.keepalive_interval_ms",
            self.transport.sse.keepalive_interval_ms,
        );
        positive("transport.sse.push_retry_ms", tr.sse.push_retry_ms);
        positive("reliable.max_unacked_bytes", rel.max_unacked_bytes);
        positive("reliable.channel_capacity", rel.channel_capacity.into());
        positive(
            "reliable.redial_backoff_initial_ms",
            rel.redial_backoff_initial_ms,
        );
        positive("reliable.session_grace_ms", rel.session_grace_ms);
        positive("mux.keepalive_interval_ms", mux.keepalive_interval_ms);
        positive("mux.max_chunk_bytes", mux.max_chunk_bytes.into());
        positive("mux.receive_window_bytes", mux.receive_window_bytes.into());
        positive(
            "transport.sse.receive_window_bytes",
            tr.sse.receive_window_bytes.into(),
        );
        positive("mux.credit_batch_bytes", mux.credit_batch_bytes.into());
        positive(
            "mux.unadvertised_window_bytes",
            mux.unadvertised_window_bytes.into(),
        );
        positive(
            "forward.copy_buffer_bytes",
            self.forward.copy_buffer_bytes.into(),
        );
        positive(
            "session.handshake_timeout_ms",
            self.session.handshake_timeout_ms,
        );
        positive(
            "session.refusal_log_interval_ms",
            self.session.refusal_log_interval_ms,
        );
        positive("session.shutdown_flush_ms", self.session.shutdown_flush_ms);
        positive("reconnect.backoff_initial_ms", rc.backoff_initial_ms);
        positive("reconnect.bumped_backoff_ms", rc.bumped_backoff_ms);
        positive("forward.dial_timeout_ms", self.forward.dial_timeout_ms);
        positive("forward.session_wait_ms", self.forward.session_wait_ms);
        positive("forward.bind_retry_ms", self.forward.bind_retry_ms);
        positive("forward.probe.interval_ms", probe.interval_ms);
        positive("forward.probe.timeout_ms", probe.timeout_ms);
        positive("telemetry.interval_ms", self.telemetry.interval_ms);
        let otlp = &self.events.otlp;
        positive("events.otlp.timeout_ms", otlp.timeout_ms);
        positive("events.otlp.batch_interval_ms", otlp.batch_interval_ms);
        positive("events.otlp.batch_max_events", otlp.batch_max_events.into());
        positive("events.otlp.queue_max_events", otlp.queue_max_events.into());
        if otlp.retry_max_ms < otlp.batch_interval_ms {
            errors.push(format!(
                "events.otlp.retry_max_ms ({}) must be at least events.otlp.batch_interval_ms ({})",
                otlp.retry_max_ms, otlp.batch_interval_ms
            ));
        }
        if otlp.batch_max_events > otlp.queue_max_events {
            errors.push(format!(
                "events.otlp.batch_max_events ({}) must be at most events.otlp.queue_max_events ({})",
                otlp.batch_max_events, otlp.queue_max_events
            ));
        }
        if !otlp.endpoint.is_empty() {
            match url::Url::parse(&otlp.endpoint) {
                Ok(u) if matches!(u.scheme(), "http" | "https") => {}
                _ => errors.push(format!(
                    "events.otlp.endpoint ({:?}) must be an http:// or https:// URL",
                    otlp.endpoint
                )),
            }
        }

        if (tr.max_message_bytes as usize) < MIN_MESSAGE_BYTES {
            errors.push(format!(
                "transport.max_message_bytes ({}) must be at least {MIN_MESSAGE_BYTES} to hold one Noise message and its framing",
                tr.max_message_bytes
            ));
        }
        if mux.dead_peer_timeout_ms <= mux.keepalive_interval_ms.saturating_mul(2) {
            errors.push(format!(
                "mux.dead_peer_timeout_ms ({}) must exceed 2 x mux.keepalive_interval_ms ({})",
                mux.dead_peer_timeout_ms, mux.keepalive_interval_ms
            ));
        }
        if mux.send_queue_bytes < mux.max_chunk_bytes {
            errors.push(format!(
                "mux.send_queue_bytes ({}) must be at least mux.max_chunk_bytes ({})",
                mux.send_queue_bytes, mux.max_chunk_bytes
            ));
        }
        if mux.max_chunk_bytes > MAX_CHUNK_LIMIT {
            errors.push(format!(
                "mux.max_chunk_bytes ({}) must be at most {MAX_CHUNK_LIMIT} to fit one Noise message",
                mux.max_chunk_bytes
            ));
        }
        let window = window_on_the_wire(mux.unadvertised_window_bytes, mux);
        if rel.max_unacked_bytes < window {
            errors.push(format!(
                "reliable.max_unacked_bytes ({}) must hold one stream's full window toward an older peer: \
                 mux.unadvertised_window_bytes ({}) in mux.max_chunk_bytes ({}) frames is {window} bytes encrypted",
                rel.max_unacked_bytes, mux.unadvertised_window_bytes, mux.max_chunk_bytes
            ));
        }
        if rel.redial_backoff_max_ms < rel.redial_backoff_initial_ms {
            errors.push(format!(
                "reliable.redial_backoff_max_ms ({}) must be at least reliable.redial_backoff_initial_ms ({})",
                rel.redial_backoff_max_ms, rel.redial_backoff_initial_ms
            ));
        }
        if rc.backoff_max_ms < rc.backoff_initial_ms {
            errors.push(format!(
                "reconnect.backoff_max_ms ({}) must be at least reconnect.backoff_initial_ms ({})",
                rc.backoff_max_ms, rc.backoff_initial_ms
            ));
        }

        let peer = MuxConfig::DEFAULT;
        let window = window_on_the_wire(SseConfig::DEFAULT.receive_window_bytes, mux);
        if rel.max_unacked_bytes < window.saturating_mul(SATURATED_STREAMS) {
            warnings.push(format!(
                "reliable.max_unacked_bytes ({}) is below {SATURATED_STREAMS} full windows of a peer with \
                 default transport.sse.receive_window_bytes ({window} bytes each, encrypted in \
                 mux.max_chunk_bytes frames); that many saturated streams on a slow link hard-close the session",
                rel.max_unacked_bytes
            ));
        }
        let peer_unacked = ReliableConfig::DEFAULT.max_unacked_bytes;
        let ours = window_on_the_wire(tr.sse.receive_window_bytes, &peer);
        if peer_unacked < ours.saturating_mul(SATURATED_STREAMS) {
            warnings.push(format!(
                "transport.sse.receive_window_bytes ({}) is over a quarter of reliable.max_unacked_bytes \
                 on a peer with defaults ({peer_unacked}); {SATURATED_STREAMS} saturated streams on a slow \
                 link hard-close its session",
                tr.sse.receive_window_bytes
            ));
        }
        if mux.keepalive_interval_ms.saturating_mul(2) >= peer.dead_peer_timeout_ms {
            warnings.push(format!(
                "mux.keepalive_interval_ms ({}) is not below half of mux.dead_peer_timeout_ms on a peer \
                 with defaults ({}); that peer declares this side dead while idle",
                mux.keepalive_interval_ms, peer.dead_peer_timeout_ms
            ));
        }
        if mux.dead_peer_timeout_ms <= peer.keepalive_interval_ms.saturating_mul(2) {
            warnings.push(format!(
                "mux.dead_peer_timeout_ms ({}) does not exceed twice mux.keepalive_interval_ms on a peer \
                 with defaults ({}); such a peer is declared dead while idle",
                mux.dead_peer_timeout_ms, peer.keepalive_interval_ms
            ));
        }
        let peer = ReliableConfig::DEFAULT;
        if rel.session_grace_ms <= peer.redial_backoff_max_ms {
            warnings.push(format!(
                "reliable.session_grace_ms ({}) does not exceed reliable.redial_backoff_max_ms on a client \
                 with defaults ({}); its redial can find the session gone",
                rel.session_grace_ms, peer.redial_backoff_max_ms
            ));
        }
        if rel.redial_backoff_max_ms >= peer.session_grace_ms {
            warnings.push(format!(
                "reliable.redial_backoff_max_ms ({}) is not below reliable.session_grace_ms on a server \
                 with defaults ({}); a redial can find the session gone",
                rel.redial_backoff_max_ms, peer.session_grace_ms
            ));
        }

        for (key, value) in [
            ("transport.ws.ping_interval_ms", ws.ping_interval_ms),
            (
                "transport.sse.keepalive_interval_ms",
                self.transport.sse.keepalive_interval_ms,
            ),
            ("mux.keepalive_interval_ms", mux.keepalive_interval_ms),
        ] {
            if value >= PROXY_SILENCE_CUTOFF_MS {
                warnings.push(format!(
                    "{key} ({value}) is at or above the egress proxy's ~{PROXY_SILENCE_CUTOFF_MS} ms silence cutoff"
                ));
            }
        }

        if errors.is_empty() {
            Ok(warnings)
        } else {
            bail!("{}", errors.join("; "))
        }
    }

    /// The mux settings of a session over `transport`.
    pub fn mux_for(&self, transport: &str) -> MuxConfig {
        let mut mux = self.mux;
        if transport == "sse" {
            mux.receive_window_bytes = self.transport.sse.receive_window_bytes;
        }
        mux
    }

    /// The defaults as TOML, headed for editors by a `#:schema` line.
    pub fn defaults_toml() -> String {
        let body = toml::to_string_pretty(&Config::default())
            .expect("the default config serializes to TOML");
        format!(
            "#:schema ./{SCHEMA_FILE}\n\
             # Every key at its default, for reference: a config file needs only the\n\
             # keys it changes. `culvert config schema > {SCHEMA_FILE}` writes the schema.\n\n{body}"
        )
    }
}

/// The JSON Schema of a config file. Each key's description ends with its
/// default and either the constraint it has against the peer's config or that
/// each side may set it independently.
pub fn schema() -> Value {
    let mut schema = schemars::schema_for!(Config).to_value();
    if let Some(defs) = schema.get_mut("$defs").and_then(Value::as_object_mut) {
        for def in defs.values_mut() {
            let Some(props) = def.get_mut("properties").and_then(Value::as_object_mut) else {
                continue;
            };
            for prop in props.values_mut() {
                annotate(prop);
            }
        }
    }
    unwrap_descriptions(&mut schema);
    let Value::Object(mut body) = schema else {
        unreachable!("a struct's schema is an object")
    };
    let mut ordered = serde_json::Map::new();
    for key in ["$schema", "title", "description"] {
        if let Some(v) = body.shift_remove(key) {
            ordered.insert(key.to_string(), v);
        }
    }
    ordered.extend(body);
    Value::Object(ordered)
}

fn annotate(prop: &mut Value) {
    let Some(obj) = prop.as_object_mut() else {
        return;
    };
    if obj.contains_key("$ref") {
        return;
    }
    let mut extra = String::new();
    if let Some(default) = obj.get("default") {
        extra.push_str(&format!(" Default: {default}."));
    }
    if let Some(Value::String(constraint)) = obj.get(PEER_COUPLED) {
        extra.push_str(&format!(" Coupled to the peer: {constraint}."));
    } else {
        extra.push_str(" Each side may set its own value.");
    }
    if let Some(Value::String(desc)) = obj.get_mut("description") {
        desc.push_str(&extra);
    }
}

/// Doc comments wrap at source width; descriptions read as one paragraph.
fn unwrap_descriptions(v: &mut Value) {
    match v {
        Value::Object(obj) => {
            for (key, child) in obj.iter_mut() {
                match child {
                    Value::String(s) if key == "description" => *s = s.replace('\n', " "),
                    _ => unwrap_descriptions(child),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(unwrap_descriptions),
        _ => {}
    }
}

/// The schema as committed under `schema/`.
pub fn schema_json() -> String {
    let mut out = serde_json::to_string_pretty(&schema()).expect("schema serializes");
    out.push('\n');
    out
}

/// Open streams a resend buffer should hold full windows for.
const SATURATED_STREAMS: u64 = 4;

/// Encrypted bytes a full send window of `window` takes on the wire, in
/// frames of the sender's `mux.max_chunk_bytes`.
fn window_on_the_wire(window: u32, sender: &MuxConfig) -> u64 {
    let credit = u64::from(window);
    let frames = credit.div_ceil(u64::from(sender.max_chunk_bytes.max(1)));
    let per_frame = (crate::proto::DATA_FRAME_OVERHEAD + crate::secure::TAG_LEN) as u64;
    credit + frames * per_frame
}

/// Milliseconds as a [`Duration`].
pub fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_is_the_defaults() {
        assert_eq!(Config::parse("").unwrap(), Config::default());
        assert!(Config::default().validate().unwrap().is_empty());
    }

    #[test]
    fn partial_file_overrides_only_its_keys() {
        let cfg = Config::parse(
            "[mux]\nkeepalive_interval_ms = 1000\n\n[transport.ws]\nclose_grace_ms = 7\n",
        )
        .unwrap();
        let mut want = Config::default();
        want.mux.keepalive_interval_ms = 1000;
        want.transport.ws.close_grace_ms = 7;
        assert_eq!(cfg, want);
    }

    #[test]
    fn unknown_key_is_rejected_with_its_path() {
        let err = Config::parse("[transport.ws]\nping_interval = 4000\n").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("transport.ws"), "{msg}");
        assert!(msg.contains("ping_interval"), "{msg}");

        let err = Config::parse("[bogus]\nx = 1\n").unwrap_err();
        assert!(format!("{err:#}").contains("bogus"), "{err:#}");
    }

    #[test]
    fn invalid_value_is_rejected_with_its_path() {
        let err = Config::parse("[mux]\nkeepalive_interval_ms = \"4s\"\n").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("mux.keepalive_interval_ms"), "{msg}");

        let err = Config::parse("[reliable]\nchannel_capacity = -1\n").unwrap_err();
        assert!(
            format!("{err:#}").contains("reliable.channel_capacity"),
            "{err:#}"
        );

        let mut cfg = Config::default();
        cfg.forward.probe.interval_ms = 0;
        let err = cfg.validate().unwrap_err();
        assert!(
            format!("{err:#}").contains("forward.probe.interval_ms"),
            "{err:#}"
        );
    }

    #[test]
    fn cross_key_check_names_both_keys() {
        let cfg =
            Config::parse("[mux]\nkeepalive_interval_ms = 5000\ndead_peer_timeout_ms = 10000\n")
                .unwrap();
        let msg = format!("{:#}", cfg.validate().unwrap_err());
        assert!(msg.contains("mux.dead_peer_timeout_ms"), "{msg}");
        assert!(msg.contains("mux.keepalive_interval_ms"), "{msg}");
    }

    #[test]
    fn a_send_queue_below_one_chunk_is_rejected() {
        let mut cfg = Config::default();
        cfg.mux.send_queue_bytes = cfg.mux.max_chunk_bytes - 1;
        let msg = format!("{:#}", cfg.validate().unwrap_err());
        assert!(msg.contains("mux.send_queue_bytes"), "{msg}");
        assert!(msg.contains("mux.max_chunk_bytes"), "{msg}");
        cfg.mux.send_queue_bytes = cfg.mux.max_chunk_bytes;
        assert!(cfg.validate().unwrap().is_empty());
    }

    #[test]
    fn a_message_limit_below_one_noise_message_is_rejected() {
        let mut cfg = Config::default();
        cfg.transport.max_message_bytes = crate::secure::NOISE_MSG_MAX as u32;
        let msg = format!("{:#}", cfg.validate().unwrap_err());
        assert!(msg.contains("transport.max_message_bytes"), "{msg}");
        cfg.transport.max_message_bytes = MIN_MESSAGE_BYTES as u32;
        assert!(cfg.validate().unwrap().is_empty());
    }

    #[test]
    fn keepalive_near_the_proxy_cutoff_warns() {
        let mut cfg = Config::default();
        cfg.mux.keepalive_interval_ms = 10_000;
        cfg.mux.dead_peer_timeout_ms = 30_000;
        let warnings = cfg.validate().unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("mux.keepalive_interval_ms") && w.contains("silence cutoff")),
            "{warnings:?}"
        );
    }

    #[test]
    fn liveness_a_default_peer_cannot_meet_warns() {
        let mut cfg = Config::default();
        cfg.mux.keepalive_interval_ms = 1_000;
        cfg.mux.dead_peer_timeout_ms = 3_000;
        let warnings = cfg.validate().unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("mux.dead_peer_timeout_ms"),
            "{warnings:?}"
        );

        let mut cfg = Config::default();
        cfg.mux.keepalive_interval_ms = 6_000;
        cfg.mux.dead_peer_timeout_ms = 30_000;
        let warnings = cfg.validate().unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("mux.keepalive_interval_ms"),
            "{warnings:?}"
        );

        let mut cfg = Config::default();
        cfg.reliable.session_grace_ms = 5_000;
        let warnings = cfg.validate().unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("reliable.session_grace_ms"),
            "{warnings:?}"
        );
    }

    #[test]
    fn resend_buffer_below_one_window_is_rejected() {
        let mut cfg = Config::default();
        cfg.reliable.max_unacked_bytes = 16_000;
        let msg = format!("{:#}", cfg.validate().unwrap_err());
        for key in [
            "reliable.max_unacked_bytes",
            "mux.unadvertised_window_bytes",
            "mux.max_chunk_bytes",
        ] {
            assert!(msg.contains(key), "{key}: {msg}");
        }

        cfg.reliable.max_unacked_bytes = 512 * 1024;
        let warnings = cfg.validate().unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("reliable.max_unacked_bytes")
                && warnings[0].contains("transport.sse.receive_window_bytes"),
            "{warnings:?}"
        );
    }

    #[test]
    fn an_sse_window_a_default_peer_cannot_buffer_warns() {
        let mut cfg = Config::default();
        cfg.transport.sse.receive_window_bytes = 32 * 1024 * 1024;
        let warnings = cfg.validate().unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("transport.sse.receive_window_bytes"),
            "{warnings:?}"
        );
        let mut cfg = Config::default();
        cfg.mux.receive_window_bytes = 32 * 1024 * 1024;
        assert!(cfg.validate().unwrap().is_empty());
    }

    #[test]
    fn an_otlp_export_is_checked_only_when_configured() {
        let cfg =
            Config::parse("[events.otlp]\nendpoint = \"http://127.0.0.1:4318/v1/logs\"\n").unwrap();
        assert!(cfg.validate().unwrap().is_empty());
        for (toml, key) in [
            ("endpoint = \"127.0.0.1:4318\"", "events.otlp.endpoint"),
            ("batch_max_events = 2000", "events.otlp.batch_max_events"),
            ("queue_max_events = 0", "events.otlp.queue_max_events"),
            ("retry_max_ms = 10", "events.otlp.retry_max_ms"),
        ] {
            let cfg = Config::parse(&format!("[events.otlp]\n{toml}\n")).unwrap();
            let msg = format!("{:#}", cfg.validate().unwrap_err());
            assert!(msg.contains(key), "{msg}");
        }
    }

    #[test]
    fn defaults_output_round_trips() {
        let text = Config::defaults_toml();
        assert!(text.starts_with("#:schema "));
        let printed: toml::Table = text.parse().unwrap();
        assert_eq!(printed, toml::Table::try_from(Config::default()).unwrap());
        assert_eq!(Config::parse(&text).unwrap(), Config::default());
    }

    #[test]
    fn committed_schema_matches_the_types() {
        let committed = include_str!("../schema/culvert-config.schema.json");
        assert!(
            committed == schema_json(),
            "schema/culvert-config.schema.json is stale; regenerate it with \
             `cargo run -- config schema > schema/culvert-config.schema.json`"
        );
    }

    #[test]
    fn every_key_has_a_description_and_default() {
        let schema = schema();
        let defs = schema["$defs"].as_object().unwrap();
        for (name, def) in defs {
            for (key, prop) in def["properties"].as_object().unwrap() {
                if prop.get("$ref").is_some() {
                    continue;
                }
                let desc = prop["description"].as_str().unwrap_or_default();
                assert!(desc.contains("Default: "), "{name}.{key}: {desc:?}");
            }
        }
        let mux = &defs["MuxConfig"]["properties"];
        for key in [
            "keepalive_interval_ms",
            "dead_peer_timeout_ms",
            "receive_window_bytes",
            "unadvertised_window_bytes",
        ] {
            let desc = mux[key]["description"].as_str().unwrap();
            assert!(desc.contains("Coupled to the peer: "), "{key}: {desc}");
        }
        let chunk = mux["max_chunk_bytes"]["description"].as_str().unwrap();
        assert!(
            chunk.contains("Each side may set its own value."),
            "{chunk}"
        );
    }
}
