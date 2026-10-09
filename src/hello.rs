//! What each side says about itself in its Noise handshake payload (message 2
//! from the responder, message 3 from the initiator; both are read only from
//! an authenticated peer).
//!
//! Byte 0 is a capability bitfield and the rest a JSON object, [`Record`].
//! A peer may add fields to the object within one protocol version: unknown
//! fields are ignored, and a field added later must have a default. Older
//! builds send either nothing or the capability byte alone, and read at most
//! byte 0 of ours.

use std::sync::{LazyLock, Mutex};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::mux::Peer;

/// The wire protocol this build speaks. Peers must speak the same one.
pub const PROTOCOL: u32 = 1;

/// The protocol of a peer whose payload carries no [`Record`].
const UNVERSIONED_PROTOCOL: u32 = 1;

/// This build's id: the commit of the git checkout it was built in, or
/// `CULVERT_BUILD` at build time, else [`UNKNOWN`].
pub const BUILD: &str = env!("CULVERT_BUILD");

/// The build id of a build that could not tell which commit it is.
pub const UNKNOWN: &str = "unknown";

/// `culvert --version`: the package version, build and protocol.
pub fn describe() -> &'static str {
    static DESCRIPTION: LazyLock<String> = LazyLock::new(|| {
        format!(
            "{} (build {BUILD}, protocol {PROTOCOL})",
            env!("CARGO_PKG_VERSION")
        )
    });
    &DESCRIPTION
}

/// The sender pings every `mux.keepalive_interval_ms`, so it may be held to
/// `mux.dead_peer_timeout_ms`.
const CAP_LIVENESS: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub protocol: u32,
    pub build: String,
    /// The transport the sender believes the session runs over.
    pub transport: String,
    /// The per-stream receive window the sender grants, in bytes; absent
    /// from builds before it, which bound nothing and credit every read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<u32>,
    /// The sender takes part in admission: a server sends a client that says
    /// so too its verdict (`Admitted` or `Bye`) before anything else, and such
    /// a client waits for it before binding its forwards.
    #[serde(default, skip_serializing_if = "is_false")]
    pub admission: bool,
    /// Client only; absent means a main session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<SessionRole>,
    /// Client only: the client process, the same across its reconnects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Client only: end a live main session for the key rather than be
    /// refused.
    #[serde(default, skip_serializing_if = "is_false")]
    pub take_over: bool,
    /// The sender answers a `TimedPing` with a `Pong`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pong: bool,
    /// The sender dials only what its `--allow-dial` lists, and closes a
    /// stream it does not take on or that fails with the cause, so a stream
    /// that ends without one ended cleanly.
    #[serde(default, skip_serializing_if = "is_false")]
    pub refusals: bool,
}

fn is_false(b: &bool) -> bool {
    !b
}

/// A key has at most one main session, which owns the forwards; side
/// sessions own none and coexist with it and with each other.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionRole {
    #[default]
    Main,
    Side,
}

/// What a client asks of the server in its handshake.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ask {
    pub role: SessionRole,
    pub instance: Option<String>,
    pub take_over: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub liveness: bool,
    /// `None` from a build that predates versioning.
    pub record: Option<Record>,
}

impl Hello {
    /// This build's payload for a session over `transport`, granting the
    /// peer `window` bytes per stream; a client adds its [`Ask`].
    pub fn ours(transport: &str, window: u32, ask: Option<&Ask>) -> Hello {
        Hello {
            liveness: true,
            record: Some(Record {
                protocol: PROTOCOL,
                build: BUILD.to_string(),
                transport: transport.to_string(),
                window: Some(window),
                admission: true,
                role: ask.map(|a| a.role),
                instance: ask.and_then(|a| a.instance.clone()),
                take_over: ask.is_some_and(|a| a.take_over),
                pong: true,
                refusals: true,
            }),
        }
    }

    /// The peer takes part in admission.
    pub fn admission(&self) -> bool {
        self.record.as_ref().is_some_and(|r| r.admission)
    }

    /// The peer polices its dials and says why a stream ended badly: a
    /// stream to an endpoint chosen per call may go over it.
    pub fn refusals(&self) -> bool {
        self.record.as_ref().is_some_and(|r| r.refusals)
    }

    /// What a client peer asks; one that says nothing asks for a main
    /// session and does not take over.
    pub fn ask(&self) -> Ask {
        match &self.record {
            Some(r) => Ask {
                role: r.role.unwrap_or_default(),
                instance: r.instance.clone(),
                take_over: r.take_over,
            },
            None => Ask::default(),
        }
    }

    /// What the mux needs to know about this peer.
    pub fn mux_peer(&self) -> Peer {
        Peer {
            pings: self.liveness,
            window: self.record.as_ref().and_then(|r| r.window),
            pongs: self.record.as_ref().is_some_and(|r| r.pong),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![if self.liveness { CAP_LIVENESS } else { 0 }];
        if let Some(record) = &self.record {
            serde_json::to_writer(&mut out, record).expect("a Record serializes");
        }
        out
    }

    /// Reads a peer's payload, refusing a peer of another protocol. The
    /// protocol is compared before the rest of the record is read, since
    /// another protocol may lay the record out differently.
    pub fn decode(bytes: &[u8]) -> Result<Hello> {
        let Some((&caps, record)) = bytes.split_first() else {
            refuse_another(UNVERSIONED_PROTOCOL.into(), UNKNOWN)?;
            return Ok(Hello {
                liveness: false,
                record: None,
            });
        };
        let liveness = caps & CAP_LIVENESS != 0;
        if record.is_empty() {
            refuse_another(UNVERSIONED_PROTOCOL.into(), UNKNOWN)?;
            return Ok(Hello {
                liveness,
                record: None,
            });
        }
        let value: serde_json::Value = serde_json::from_slice(record)
            .context("peer handshake payload is unreadable; it may speak another protocol")?;
        let theirs = value
            .get("protocol")
            .and_then(serde_json::Value::as_u64)
            .context("peer handshake payload carries no protocol")?;
        refuse_another(
            theirs,
            value
                .get("build")
                .and_then(|b| b.as_str())
                .unwrap_or(UNKNOWN),
        )?;
        let record: Record = serde_json::from_value(value).context("peer handshake payload")?;
        if record.window == Some(0) {
            bail!("peer handshake payload grants a zero receive window");
        }
        Ok(Hello {
            liveness,
            record: Some(record),
        })
    }
}

/// The peer speaks another protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolMismatch {
    pub theirs: u64,
    pub build: String,
}

impl std::fmt::Display for ProtocolMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "protocol mismatch: the peer speaks protocol {} (build {}), \
             this side speaks protocol {PROTOCOL} (build {BUILD}); upgrade the older side",
            self.theirs, self.build
        )
    }
}

impl std::error::Error for ProtocolMismatch {}

fn refuse_another(theirs: u64, build: &str) -> Result<()> {
    if theirs != u64::from(PROTOCOL) {
        return Err(ProtocolMismatch {
            theirs,
            build: build.to_string(),
        }
        .into());
    }
    Ok(())
}

/// Logs what is notable about the peer each time it changes: a peer from
/// before versioning, or one on another build.
#[derive(Debug, Default)]
pub struct PeerLog(Mutex<Option<Option<(u32, String)>>>);

impl PeerLog {
    pub fn note(&self, peer: &Hello) {
        let seen = peer.record.as_ref().map(|v| (v.protocol, v.build.clone()));
        let mut last = self.0.lock().unwrap();
        if last.as_ref() == Some(&seen) {
            return;
        }
        match &seen {
            None => tracing::info!(
                "peer predates protocol versioning; accepted as protocol {UNVERSIONED_PROTOCOL}"
            ),
            Some((protocol, build)) if build != BUILD || BUILD == UNKNOWN => tracing::warn!(
                "peer runs build {build}, this side build {BUILD} (both protocol {protocol})"
            ),
            Some((protocol, _)) => {
                tracing::info!("peer runs this build, {BUILD} (protocol {protocol})")
            }
        }
        *last = Some(seen);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(protocol: u32) -> Hello {
        Hello {
            liveness: true,
            record: Some(Record {
                protocol,
                build: "other".into(),
                transport: "ws".into(),
                window: None,
                admission: false,
                role: None,
                instance: None,
                take_over: false,
                pong: false,
                refusals: false,
            }),
        }
    }

    const WINDOW: u32 = 1 << 20;

    #[test]
    fn ours_round_trips() {
        let hello = Hello::ours("ws", WINDOW, None);
        assert_eq!(Hello::decode(&hello.encode()).unwrap(), hello);
    }

    /// A build that reads only byte 0 arms liveness against ours.
    #[test]
    fn byte_zero_still_announces_liveness() {
        assert_eq!(Hello::ours("sse", WINDOW, None).encode()[0] & 1, 1);
    }

    #[test]
    fn empty_payload_is_an_unversioned_peer_without_liveness() {
        let hello = Hello::decode(&[]).unwrap();
        assert_eq!(
            hello,
            Hello {
                liveness: false,
                record: None
            }
        );
    }

    #[test]
    fn capability_byte_alone_is_an_unversioned_peer_with_liveness() {
        let hello = Hello::decode(&[1]).unwrap();
        assert_eq!(
            hello,
            Hello {
                liveness: true,
                record: None
            }
        );
    }

    #[test]
    fn unknown_fields_and_capability_bits_are_ignored() {
        let mut bytes = vec![0b1000_0001];
        bytes.extend_from_slice(
            br#"{"protocol":1,"build":"next","transport":"ws","later":[1],"also":{"x":2}}"#,
        );
        let hello = Hello::decode(&bytes).unwrap();
        assert!(hello.liveness);
        assert_eq!(hello.record.unwrap().build, "next");
    }

    /// A record from before window advertisement grants none; ours does, and
    /// a zero window is refused.
    #[test]
    fn the_window_is_optional_and_never_zero() {
        let before = br#"{"protocol":1,"build":"3468d22614a3","transport":"ws"}"#;
        let hello = Hello::decode(&[&[1u8][..], before].concat()).unwrap();
        assert_eq!(
            hello.mux_peer(),
            Peer {
                pings: true,
                window: None,
                pongs: false,
            }
        );
        for unversioned in [&[][..], &[1][..]] {
            assert_eq!(Hello::decode(unversioned).unwrap().mux_peer().window, None);
        }
        let ours = Hello::decode(&Hello::ours("ws", WINDOW, None).encode()).unwrap();
        assert_eq!(ours.mux_peer().window, Some(WINDOW));
        let zero = br#"{"protocol":1,"build":"x","transport":"ws","window":0}"#;
        assert!(Hello::decode(&[&[1u8][..], zero].concat()).is_err());
    }

    /// A record from before admission, or without the client fields, asks
    /// for a main session that does not take over and takes no part in
    /// admission.
    #[test]
    fn admission_fields_are_optional() {
        let before = br#"{"protocol":1,"build":"3127b40a1b2c","transport":"ws","window":65536}"#;
        let hello = Hello::decode(&[&[1u8][..], before].concat()).unwrap();
        assert!(!hello.admission());
        assert_eq!(hello.ask(), Ask::default());
        assert_eq!(hello.ask().role, SessionRole::Main);
        for unversioned in [&[][..], &[1][..]] {
            let hello = Hello::decode(unversioned).unwrap();
            assert!(!hello.admission());
            assert_eq!(hello.ask(), Ask::default());
        }

        let server = Hello::ours("ws", WINDOW, None);
        let encoded = server.encode();
        let json = std::str::from_utf8(&encoded[1..]).unwrap();
        assert!(json.contains(r#""admission":true"#), "{json}");
        for client_only in ["role", "instance", "take_over"] {
            assert!(!json.contains(client_only), "{json}");
        }
        assert!(Hello::decode(&encoded).unwrap().admission());

        let ask = Ask {
            role: SessionRole::Side,
            instance: Some("i-1".into()),
            take_over: true,
        };
        let client = Hello::decode(&Hello::ours("sse", WINDOW, Some(&ask)).encode()).unwrap();
        assert_eq!(client.ask(), ask);
        let json = br#"{"protocol":1,"build":"x","transport":"ws","role":"side"}"#;
        let side = Hello::decode(&[&[1u8][..], json].concat()).unwrap();
        assert_eq!(side.ask().role, SessionRole::Side);
    }

    #[test]
    fn another_protocol_is_refused_naming_both() {
        let msg = format!(
            "{:#}",
            Hello::decode(&peer(PROTOCOL + 1).encode()).unwrap_err()
        );
        assert!(msg.contains("protocol mismatch"), "{msg}");
        assert!(msg.contains(&format!("protocol {}", PROTOCOL + 1)), "{msg}");
        assert!(msg.contains(&format!("protocol {PROTOCOL}")), "{msg}");
        assert!(msg.contains("build other") && msg.contains(BUILD), "{msg}");
        Hello::decode(&peer(PROTOCOL).encode()).unwrap();
    }

    /// Another protocol may drop or retype every field but `protocol`: it is
    /// still refused as a mismatch.
    #[test]
    fn another_protocol_with_another_record_is_refused_as_a_mismatch() {
        let bytes = [&[1u8][..], br#"{"protocol":2,"build":7,"links":[]}"#].concat();
        let msg = format!("{:#}", Hello::decode(&bytes).unwrap_err());
        assert!(msg.contains("protocol mismatch"), "{msg}");
        assert!(msg.contains("protocol 2 (build unknown)"), "{msg}");
    }

    #[test]
    fn unreadable_record_is_an_error() {
        assert!(Hello::decode(b"\x01{not json").is_err());
        assert!(Hello::decode(b"\x01{\"build\":\"x\"}").is_err());
    }

    fn other_build() -> Hello {
        Hello {
            liveness: true,
            record: Some(Record {
                protocol: PROTOCOL,
                build: "other".into(),
                transport: "ws".into(),
                window: None,
                admission: false,
                role: None,
                instance: None,
                take_over: false,
                pong: false,
                refusals: false,
            }),
        }
    }

    #[test]
    fn peer_log_notes_an_unversioned_peer_once() {
        let log = PeerLog::default();
        let unversioned = Hello::decode(&[1]).unwrap();
        let lines = crate::testlog::capture(|| {
            for _ in 0..3 {
                log.note(&unversioned);
            }
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("INFO"), "{lines:?}");
        assert!(
            lines[0].contains("predates protocol versioning"),
            "{lines:?}"
        );
    }

    #[test]
    fn peer_log_warns_of_another_build_once_per_change() {
        let log = PeerLog::default();
        let lines = crate::testlog::capture(|| {
            log.note(&other_build());
            log.note(&other_build());
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("WARN"), "{lines:?}");
        assert!(
            lines[0].contains("build other") && lines[0].contains(BUILD),
            "{lines:?}"
        );

        let lines = crate::testlog::capture(|| log.note(&Hello::ours("ws", WINDOW, None)));
        assert_eq!(lines.len(), 1, "{lines:?}");
        let level = if BUILD == UNKNOWN { "WARN" } else { "INFO" };
        assert!(lines[0].contains(level), "{lines:?}");

        let lines = crate::testlog::capture(|| log.note(&other_build()));
        assert_eq!(lines.len(), 1, "a change back went unlogged: {lines:?}");
    }
}
