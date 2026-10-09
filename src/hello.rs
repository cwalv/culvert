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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub liveness: bool,
    /// `None` from a build that predates versioning.
    pub record: Option<Record>,
}

impl Hello {
    /// This build's payload for a session over `transport`, granting the
    /// peer `window` bytes per stream.
    pub fn ours(transport: &str, window: u32) -> Hello {
        Hello {
            liveness: true,
            record: Some(Record {
                protocol: PROTOCOL,
                build: BUILD.to_string(),
                transport: transport.to_string(),
                window: Some(window),
            }),
        }
    }

    /// What the mux needs to know about this peer.
    pub fn mux_peer(&self) -> Peer {
        Peer {
            pings: self.liveness,
            window: self.record.as_ref().and_then(|r| r.window),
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

fn refuse_another(theirs: u64, build: &str) -> Result<()> {
    if theirs != u64::from(PROTOCOL) {
        bail!(
            "protocol mismatch: the peer speaks protocol {theirs} (build {build}), \
             this side speaks protocol {PROTOCOL} (build {BUILD}); upgrade the older side"
        );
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
            }),
        }
    }

    const WINDOW: u32 = 1 << 20;

    #[test]
    fn ours_round_trips() {
        let hello = Hello::ours("ws", WINDOW);
        assert_eq!(Hello::decode(&hello.encode()).unwrap(), hello);
    }

    /// A build that reads only byte 0 arms liveness against ours.
    #[test]
    fn byte_zero_still_announces_liveness() {
        assert_eq!(Hello::ours("sse", WINDOW).encode()[0] & 1, 1);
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
            br#"{"protocol":1,"build":"next","transport":"ws","role":"side","later":[1]}"#,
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
                window: None
            }
        );
        for unversioned in [&[][..], &[1][..]] {
            assert_eq!(Hello::decode(unversioned).unwrap().mux_peer().window, None);
        }
        let ours = Hello::decode(&Hello::ours("ws", WINDOW).encode()).unwrap();
        assert_eq!(ours.mux_peer().window, Some(WINDOW));
        let zero = br#"{"protocol":1,"build":"x","transport":"ws","window":0}"#;
        assert!(Hello::decode(&[&[1u8][..], zero].concat()).is_err());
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

        let lines = crate::testlog::capture(|| log.note(&Hello::ours("ws", WINDOW)));
        assert_eq!(lines.len(), 1, "{lines:?}");
        let level = if BUILD == UNKNOWN { "WARN" } else { "INFO" };
        assert!(lines[0].contains(level), "{lines:?}");

        let lines = crate::testlog::capture(|| log.note(&other_build()));
        assert_eq!(lines.len(), 1, "a change back went unlogged: {lines:?}");
    }
}
