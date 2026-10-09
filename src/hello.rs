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

/// The wire protocol this build speaks. Peers must speak the same one.
pub const PROTOCOL: u32 = 1;

/// The protocol of a peer whose payload carries no [`Record`].
const UNVERSIONED_PROTOCOL: u32 = 1;

/// This build's id: the git commit it was built from, or `CULVERT_BUILD` at
/// build time.
pub const BUILD: &str = env!("CULVERT_BUILD");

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub liveness: bool,
    /// `None` from a build that predates versioning.
    pub record: Option<Record>,
}

impl Hello {
    /// This build's payload for a session over `transport`.
    pub fn ours(transport: &str) -> Hello {
        Hello {
            liveness: true,
            record: Some(Record {
                protocol: PROTOCOL,
                build: BUILD.to_string(),
                transport: transport.to_string(),
            }),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![if self.liveness { CAP_LIVENESS } else { 0 }];
        if let Some(record) = &self.record {
            serde_json::to_writer(&mut out, record).expect("a Record serializes");
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Hello> {
        let Some((&caps, record)) = bytes.split_first() else {
            return Ok(Hello {
                liveness: false,
                record: None,
            });
        };
        let parsed = if record.is_empty() {
            None
        } else {
            Some(serde_json::from_slice(record).context("peer handshake payload")?)
        };
        Ok(Hello {
            liveness: caps & CAP_LIVENESS != 0,
            record: parsed,
        })
    }

    pub fn protocol(&self) -> u32 {
        self.record
            .as_ref()
            .map_or(UNVERSIONED_PROTOCOL, |v| v.protocol)
    }

    /// Refuses a peer that speaks another protocol, naming both sides.
    pub fn check(&self) -> Result<()> {
        let theirs = self.protocol();
        if theirs != PROTOCOL {
            let build = self.record.as_ref().map_or("unknown", |v| v.build.as_str());
            bail!(
                "protocol mismatch: the peer speaks protocol {theirs} (build {build}), \
                 this side speaks protocol {PROTOCOL} (build {BUILD}); upgrade the older side"
            );
        }
        Ok(())
    }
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
            Some((protocol, build)) if build != BUILD => tracing::warn!(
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
            }),
        }
    }

    #[test]
    fn ours_round_trips() {
        let hello = Hello::ours("ws");
        assert_eq!(Hello::decode(&hello.encode()).unwrap(), hello);
    }

    /// A build that reads only byte 0 arms liveness against ours.
    #[test]
    fn byte_zero_still_announces_liveness() {
        assert_eq!(Hello::ours("sse").encode()[0] & 1, 1);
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
        hello.check().unwrap();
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
        hello.check().unwrap();
    }

    #[test]
    fn unknown_fields_and_capability_bits_are_ignored() {
        let mut bytes = vec![0b1000_0001];
        bytes.extend_from_slice(
            br#"{"protocol":1,"build":"next","transport":"ws","role":"side","window":1048576}"#,
        );
        let hello = Hello::decode(&bytes).unwrap();
        assert!(hello.liveness);
        assert_eq!(hello.record.unwrap().build, "next");
    }

    #[test]
    fn another_protocol_is_refused_naming_both() {
        let msg = format!("{:#}", peer(PROTOCOL + 1).check().unwrap_err());
        assert!(msg.contains("protocol mismatch"), "{msg}");
        assert!(msg.contains(&format!("protocol {}", PROTOCOL + 1)), "{msg}");
        assert!(msg.contains(&format!("protocol {PROTOCOL}")), "{msg}");
        assert!(msg.contains("build other") && msg.contains(BUILD), "{msg}");
        peer(PROTOCOL).check().unwrap();
    }

    #[test]
    fn unreadable_record_is_an_error() {
        assert!(Hello::decode(b"\x01{not json").is_err());
    }
}
