//! Mux wire frames and their on-wire codec (M3): a compact `postcard` binary
//! encoding, one `Frame` per Noise message.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub type StreamId = u32;

/// Worst-case bytes a `Data` frame's encoding adds to its payload: the
/// variant tag plus the stream id and length varints (a length that fits one
/// Noise message takes at most 3).
pub const DATA_FRAME_OVERHEAD: usize = 1 + 5 + 3;

/// One multiplexed control/data message. Many streams share one secure channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Frame {
    /// Open a new logical stream; the peer dials `dial` (an endpoint spec) on its side.
    Open { id: StreamId, dial: String },
    /// Payload bytes for an open stream. A byte string encodes exactly as a
    /// sequence of `u8` does, so either reads the other.
    Data {
        id: StreamId,
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
    },
    /// Grant the peer additional flow-control credit (bytes) for a stream.
    Credit { id: StreamId, bytes: u32 },
    /// Close a stream, optionally with an error reason.
    Close { id: StreamId, error: Option<String> },
    /// Liveness keepalive (sent well under the ~10s egress-proxy silence cutoff).
    Ping,
}

impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("Frame serialization is infallible")
    }

    pub fn decode(bytes: &[u8]) -> Result<Frame> {
        postcard::from_bytes(bytes).context("decode frame")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(f: Frame) {
        let encoded = f.encode();
        let decoded = Frame::decode(&encoded).unwrap();
        assert_eq!(f, decoded);
    }

    #[test]
    fn roundtrips_open() {
        roundtrip(Frame::Open {
            id: 7,
            dial: "unix:/tmp/x.sock".into(),
        });
    }

    #[test]
    fn roundtrips_data() {
        roundtrip(Frame::Data {
            id: 3,
            bytes: vec![1, 2, 3, 4, 5],
        });
    }

    #[test]
    fn roundtrips_data_empty() {
        roundtrip(Frame::Data {
            id: 3,
            bytes: vec![],
        });
    }

    #[test]
    fn roundtrips_credit() {
        roundtrip(Frame::Credit {
            id: 42,
            bytes: 65536,
        });
    }

    #[test]
    fn roundtrips_close_with_error() {
        roundtrip(Frame::Close {
            id: 1,
            error: Some("peer reset".into()),
        });
    }

    #[test]
    fn roundtrips_close_without_error() {
        roundtrip(Frame::Close { id: 1, error: None });
    }

    #[test]
    fn roundtrips_ping() {
        roundtrip(Frame::Ping);
    }

    #[test]
    fn data_frame_overhead_is_an_upper_bound() {
        let payload = crate::secure::MAX_PLAINTEXT - DATA_FRAME_OVERHEAD;
        let frame = Frame::Data {
            id: StreamId::MAX,
            bytes: vec![0; payload],
        };
        assert!(frame.encode().len() <= crate::secure::MAX_PLAINTEXT);
    }

    /// `Frame` as it was before `Data` carried a byte string.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    enum SequenceFrame {
        Open { id: StreamId, dial: String },
        Data { id: StreamId, bytes: Vec<u8> },
        Credit { id: StreamId, bytes: u32 },
        Close { id: StreamId, error: Option<String> },
        Ping,
    }

    #[test]
    fn data_is_the_same_bytes_as_a_sequence_of_u8() {
        for len in [0, 1, 127, 128, 300, 16_384, MAX_CHUNK_PAYLOAD] {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 7 % 256) as u8).collect();
            for id in [1, 127, 128, StreamId::MAX] {
                let ours = Frame::Data {
                    id,
                    bytes: bytes.clone(),
                };
                let theirs = SequenceFrame::Data {
                    id,
                    bytes: bytes.clone(),
                };
                let theirs_wire = postcard::to_stdvec(&theirs).unwrap();
                assert_eq!(ours.encode(), theirs_wire, "len {len} id {id}");
                assert_eq!(Frame::decode(&theirs_wire).unwrap(), ours);
                let back: SequenceFrame = postcard::from_bytes(&ours.encode()).unwrap();
                assert_eq!(back, theirs);
            }
        }
    }

    const MAX_CHUNK_PAYLOAD: usize = crate::secure::MAX_PLAINTEXT - DATA_FRAME_OVERHEAD;

    #[test]
    fn decode_rejects_garbage() {
        assert!(Frame::decode(&[0xff, 0xff, 0xff]).is_err());
    }
}
