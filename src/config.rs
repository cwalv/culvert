//! Every networking constant, in one typed config. The compiled-in defaults
//! are the shipped behaviour; a TOML file passed with `--config` overrides any
//! subset of keys. Values are plain numbers whose unit is in the key name.

use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Where editors find the schema; written as the `#:schema` header of
/// `culvert config defaults`.
pub const SCHEMA_URL: &str =
    "https://raw.githubusercontent.com/cwalv/culvert/main/schema/culvert-config.schema.json";

/// The egress proxy finalizes a connection silent this long; a keepalive at
/// or above it is reported as a warning.
const PROXY_SILENCE_CUTOFF_MS: u64 = 10_000;

/// Largest mux `Data` payload that still fits one Noise message.
pub const MAX_CHUNK_LIMIT: u32 =
    (crate::secure::MAX_PLAINTEXT - crate::proto::DATA_FRAME_OVERHEAD) as u32;

/// Schema key marking a value both peers must set identically.
const PEERS_MUST_AGREE: &str = "x-culvert-peers-must-agree";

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
}

/// The two link transports between client and server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TransportConfig {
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
}

impl SseConfig {
    pub const DEFAULT: SseConfig = SseConfig {
        keepalive_interval_ms: 8_000,
    };
}

/// The reliable-delivery layer under the SSE transport: sequence numbers,
/// acks, the resend buffer and resume.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ReliableConfig {
    /// Cap on each side's sent-but-unacked resend buffer, in bytes. Reaching
    /// it means the peer stopped acking, and the session hard-closes.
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
    pub redial_backoff_max_ms: u64,
    /// Server only: how long a finished session may keep flushing its last
    /// messages down the `/poll` stream, in milliseconds.
    pub final_flush_ms: u64,
    /// Server only: how long a session outlives its last `/poll` without a
    /// resume before it is torn down, in milliseconds.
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
    /// Period of the mux `Ping` each side sends, in milliseconds. Must stay
    /// under the egress proxy's ~10 s silence cutoff.
    pub keepalive_interval_ms: u64,
    /// How long a peer that announced pings in its handshake may stay silent
    /// before the tunnel is declared dead, in milliseconds. Must exceed twice
    /// `mux.keepalive_interval_ms` (and the peer's interval).
    pub dead_peer_timeout_ms: u64,
    /// Largest payload of one `Data` frame, in bytes.
    #[schemars(extend("x-culvert-peers-must-agree" = true))]
    pub max_chunk_bytes: u32,
    /// Send window each stream direction starts with, in bytes; the receiver
    /// replenishes it with `Credit` as it drains.
    #[schemars(extend("x-culvert-peers-must-agree" = true))]
    pub initial_credit_bytes: u32,
}

impl MuxConfig {
    pub const DEFAULT: MuxConfig = MuxConfig {
        keepalive_interval_ms: 4_000,
        dead_peer_timeout_ms: 12_000,
        max_chunk_bytes: 16 * 1024,
        initial_credit_bytes: 256 * 1024,
    };
}

/// One authenticated session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SessionConfig {
    /// Deadline for the Noise handshake, in milliseconds. The client also
    /// bounds each transport dial by it.
    pub handshake_timeout_ms: u64,
    /// Server only: how long a new session waits for the one it supersedes to
    /// release its listeners before binding its own, in milliseconds.
    pub takeover_timeout_ms: u64,
}

impl SessionConfig {
    pub const DEFAULT: SessionConfig = SessionConfig {
        handshake_timeout_ms: 10_000,
        takeover_timeout_ms: 5_000,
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
}

impl ReconnectConfig {
    pub const DEFAULT: ReconnectConfig = ReconnectConfig {
        enabled: true,
        backoff_initial_ms: 500,
        backoff_max_ms: 30_000,
        backoff_reset_after_ms: 10_000,
    };
}

/// The socket forwarder.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ForwardConfig {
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
    TelemetryConfig
);

impl TransportConfig {
    pub const DEFAULT: TransportConfig = TransportConfig {
        ws: WsConfig::DEFAULT,
        sse: SseConfig::DEFAULT,
    };
}

impl ForwardConfig {
    pub const DEFAULT: ForwardConfig = ForwardConfig {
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
        let ws = &self.transport.ws;
        let rel = &self.reliable;
        let mux = &self.mux;
        let rc = &self.reconnect;
        let probe = &self.forward.probe;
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
        positive("reliable.max_unacked_bytes", rel.max_unacked_bytes);
        positive("reliable.channel_capacity", rel.channel_capacity.into());
        positive(
            "reliable.redial_backoff_initial_ms",
            rel.redial_backoff_initial_ms,
        );
        positive("reliable.session_grace_ms", rel.session_grace_ms);
        positive("mux.keepalive_interval_ms", mux.keepalive_interval_ms);
        positive("mux.max_chunk_bytes", mux.max_chunk_bytes.into());
        positive(
            "session.handshake_timeout_ms",
            self.session.handshake_timeout_ms,
        );
        positive("reconnect.backoff_initial_ms", rc.backoff_initial_ms);
        positive("forward.probe.interval_ms", probe.interval_ms);
        positive("forward.probe.timeout_ms", probe.timeout_ms);
        positive("telemetry.interval_ms", self.telemetry.interval_ms);

        if mux.dead_peer_timeout_ms <= mux.keepalive_interval_ms.saturating_mul(2) {
            errors.push(format!(
                "mux.dead_peer_timeout_ms ({}) must exceed 2 x mux.keepalive_interval_ms ({})",
                mux.dead_peer_timeout_ms, mux.keepalive_interval_ms
            ));
        }
        if mux.max_chunk_bytes > MAX_CHUNK_LIMIT {
            errors.push(format!(
                "mux.max_chunk_bytes ({}) must be at most {MAX_CHUNK_LIMIT} to fit one Noise message",
                mux.max_chunk_bytes
            ));
        }
        if mux.initial_credit_bytes < mux.max_chunk_bytes {
            errors.push(format!(
                "mux.initial_credit_bytes ({}) must be at least mux.max_chunk_bytes ({})",
                mux.initial_credit_bytes, mux.max_chunk_bytes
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

    /// The defaults as TOML, headed for editors by a `#:schema` line.
    pub fn defaults_toml() -> String {
        let body = toml::to_string_pretty(&Config::default())
            .expect("the default config serializes to TOML");
        format!("#:schema {SCHEMA_URL}\n\n{body}")
    }
}

/// The JSON Schema of a config file. Each key's description ends with its
/// default and, where it applies, that both peers must use the same value.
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
    if obj.get(PEERS_MUST_AGREE) == Some(&Value::Bool(true)) {
        extra.push_str(" Both peers must use the same value.");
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

        let mut cfg = Config::default();
        cfg.mux.initial_credit_bytes = 1024;
        let msg = format!("{:#}", cfg.validate().unwrap_err());
        assert!(msg.contains("mux.initial_credit_bytes"), "{msg}");
        assert!(msg.contains("mux.max_chunk_bytes"), "{msg}");
    }

    #[test]
    fn keepalive_near_the_proxy_cutoff_warns() {
        let mut cfg = Config::default();
        cfg.mux.keepalive_interval_ms = 10_000;
        cfg.mux.dead_peer_timeout_ms = 30_000;
        let warnings = cfg.validate().unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("mux.keepalive_interval_ms"));
    }

    #[test]
    fn defaults_output_round_trips() {
        let text = Config::defaults_toml();
        assert!(text.starts_with("#:schema "));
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
        let chunk = &defs["MuxConfig"]["properties"]["max_chunk_bytes"]["description"];
        assert!(chunk.as_str().unwrap().contains("Both peers"));
    }
}
