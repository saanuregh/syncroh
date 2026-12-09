// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The syncroh wire protocol: messages and their framing (decisions 12, 43).
//!
//! Devices negotiate the version by ALPN: each offers and accepts the current version and the
//! previous one ([`Version`]), and a connection runs the newest both speak. `syncroh/3` adds
//! the outboard messages ([`Message::GetOutboard`] and its answers, M4 decision 4); a
//! `syncroh/2` session never carries them, and is otherwise byte for byte what it was.
//! `syncroh/4` adds the requests that name the path whose content they ask for
//! ([`Message::GetPathBlocks`], [`Message::GetPathOutboard`], M5 decision 2), answered like
//! the hash-only ones; a `syncroh/3` or `syncroh/2` session never carries them.
//!
//! A frame is a u32 big-endian length, then a postcard-encoded [`Message`]. Each message kind
//! has its own size limit ([`frame_limit`]): [`SMALL_FRAME`] for control messages and block
//! requests, [`MEDIUM_FRAME`] for log and batch requests and acknowledgements, and
//! [`MAX_FRAME`] only for log entries, batches, block data, proposals and outboards. The reader
//! checks the limit from the length and the message's first byte (postcard's variant index)
//! before it reads the rest.
//!
//! A connection carries one control stream, opened by the dialer, for the hello, the membership
//! log, index batches and acknowledgements, and one bidirectional stream per block or outboard
//! request, opened by the requester. See `transport::session` for the state machine.

mod hello;

use std::time::Duration;

use iroh::endpoint::{ReadError, ReadExactError, RecvStream, SendStream, WriteError};
use serde::{Deserialize, Serialize};
use syncroh_core::ack::SignedAck;
use syncroh_core::crypto::{PublicKey, Signature};
use syncroh_core::index::{BaseChunk, SignedBatch};
use syncroh_core::log::LogHash;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::BatchRequest;

use crate::proposals::Proposal;

pub use hello::{
    HelloError, Party, Role, Transcript, sign_enrolling_hello, sign_hello, verify_enrolling_hello,
    verify_hello,
};

/// The ALPN of the current protocol version, [`Version::V4`].
pub const ALPN: &[u8] = b"syncroh/4";
/// The ALPN of the previous version, [`Version::V3`], still offered and accepted.
pub const PREVIOUS_ALPN: &[u8] = b"syncroh/3";
/// The ALPN of [`Version::V2`], which only a device limited to [`Version::V3`] still speaks.
const V2_ALPN: &[u8] = b"syncroh/2";
/// The ALPN of pairing (`crate::pairing`), which only an inviter's temporary endpoint accepts.
pub const PAIR_ALPN: &[u8] = b"syncroh/pair/1";
/// The version a hello carries on a connection that negotiated the current version; each
/// device remembers what its peers announced, so a cluster change that needs a newer version
/// waits until every member runs one.
pub const PROTOCOL_VERSION: u16 = Version::CURRENT.number();
/// The largest frame body of any message: log entries, batches, block data and outboards.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;
/// Log and batch requests and acknowledgements, which list hashes or per-author progress.
pub const MEDIUM_FRAME: usize = 1024 * 1024;
/// Every other message, including the hello (about 7.3 KB) and block requests.
pub const SMALL_FRAME: usize = 32 * 1024;
/// The largest file whose outboard one [`Message::Outboard`] carries: 16 GiB. The outboard
/// holds a 64-byte hash pair per 64 KiB chunk group but one, so this file's is 64 bytes under
/// [`MAX_FRAME`], which leaves room for the message's own few bytes. Files are not limited
/// otherwise; a larger one is always fetched whole.
pub const MAX_OUTBOARD_FILE: u64 = (MAX_FRAME as u64 / HASH_PAIR_BYTES) * CHUNK_GROUP_BYTES;
const HASH_PAIR_BYTES: u64 = 64;
const CHUNK_GROUP_BYTES: u64 = 64 * 1024;

/// A protocol version a connection can run, oldest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Version {
    /// `syncroh/2`.
    V2,
    /// `syncroh/3`: `syncroh/2` and the outboard messages.
    V3,
    /// `syncroh/4`: `syncroh/3` and the path-naming requests.
    V4,
}

impl Version {
    pub const CURRENT: Version = Version::V4;

    /// The number hellos carry.
    pub const fn number(self) -> u16 {
        match self {
            Version::V2 => 2,
            Version::V3 => 3,
            Version::V4 => 4,
        }
    }

    /// Its ALPN, which is also the exporter label of its hello transcript.
    pub fn alpn(self) -> &'static [u8] {
        match self {
            Version::V2 => V2_ALPN,
            Version::V3 => PREVIOUS_ALPN,
            Version::V4 => ALPN,
        }
    }

    pub fn from_alpn(alpn: &[u8]) -> Option<Version> {
        [Version::V4, Version::V3, Version::V2]
            .into_iter()
            .find(|version| version.alpn() == alpn)
    }

    /// The ALPNs a device whose newest version is `self` offers and accepts, newest first:
    /// `self` and the version before it (decision 43).
    pub fn alpns(self) -> Vec<Vec<u8>> {
        match self {
            Version::V2 => vec![V2_ALPN.to_vec()],
            Version::V3 => vec![PREVIOUS_ALPN.to_vec(), V2_ALPN.to_vec()],
            Version::V4 => vec![ALPN.to_vec(), PREVIOUS_ALPN.to_vec()],
        }
    }

    /// Whether a session of this version carries [`Message::GetOutboard`].
    pub fn has_outboards(self) -> bool {
        self >= Version::V3
    }

    /// Whether a session of this version carries [`Message::GetPathBlocks`] and
    /// [`Message::GetPathOutboard`].
    pub fn names_paths(self) -> bool {
        self >= Version::V4
    }
}

/// The exporter label of the pairing transcript.
pub const PAIR_EXPORTER_LABEL: &[u8] = b"syncroh/pair/1";

/// Variants are matched to their size limit by index in [`frame_limit`]; append new ones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Message {
    Hello(Hello),
    /// Every live head of the sender's membership log: during setup, and again whenever the
    /// sender's log gains entries.
    LogHeads {
        heads: Vec<LogHash>,
    },
    /// `have` lists every entry hash the sender holds when it lacks one of the peer's heads.
    /// During setup each side sends one, with `None` when it lacks nothing; afterwards only
    /// when it lacks something. At most one is answered at a time.
    LogRequest {
        have: Option<Vec<LogHash>>,
    },
    /// Entries the requester lacks, encoded with `Entry::to_bytes`, parents first; one or more
    /// frames, then [`Message::LogEnd`].
    LogEntries {
        entries: Vec<Vec<u8>>,
    },
    LogEnd,
    /// At most one in flight per session: the next only after [`Message::BatchesDone`].
    RequestBatches(BatchRequest),
    /// One signed batch answering a [`Message::RequestBatches`].
    Batch(SignedBatch),
    /// The answer to a [`Message::RequestBatches`] is complete; `denied` when the requester may
    /// not read the folder, or lost the right while it was answered.
    BatchesDone {
        folder: String,
        denied: bool,
    },
    /// The only message on a block stream from the requester, or on `syncroh/4`
    /// [`Message::GetPathBlocks`]. `ranges` are half-open BLAKE3 chunk (1 KiB) ranges, sorted
    /// and disjoint.
    GetBlocks {
        folder: String,
        content: [u8; 32],
        ranges: Vec<(u64, u64)>,
    },
    /// Bao-encoded `ranges` (chunk-group aligned), verifiable on their own against the root.
    Blocks {
        ranges: Vec<(u64, u64)>,
        encoded: Vec<u8>,
    },
    BlocksEnd,
    BlocksRefused(BlocksRefusal),
    /// One signed batch sent unasked: the sender's own new batch, or another author's that it
    /// relays (decision 51). Only these are relayed further; answers to a request are not.
    PushedBatch(SignedBatch),
    /// An open M-of-N proposal with the signatures the sender holds, sent only between
    /// effective admins: the sender's own new proposal or approval, every open one when a
    /// session starts, or one passed on that brought signatures (`transport::proposals`).
    Proposal(Box<Proposal>),
    /// A member's signed acknowledgement of a folder (M2 decision 3), sent only to peers that
    /// may read the folder: the sender's own when its committed progress changed, stored ones
    /// when a session starts, or one passed on that raised a value the sender stored.
    Ack(Box<SignedAck>),
    /// [`Message::Batch`] for the first batch of a base (M2 decision 2), which carries its
    /// `BaseInfo` apart so every other batch keeps its bytes.
    BaseBatch(Box<BaseChunk>),
    /// [`Message::PushedBatch`] for the first batch of a base.
    PushedBaseBatch(Box<BaseChunk>),
    /// `syncroh/3` and later. The only message on an outboard stream from the requester, or on
    /// `syncroh/4` [`Message::GetPathOutboard`]. The requester holds an older version of the
    /// file and wants to know which of its 64 KiB groups it can keep (M4 decision 4). Checked
    /// like [`Message::GetBlocks`].
    GetOutboard {
        folder: String,
        content: [u8; 32],
    },
    /// The answer to a [`Message::GetOutboard`]: the content's size and its post-order hash
    /// pairs for 64 KiB groups (`scan::hash`'s outboard file without the size prefix). The
    /// requester checks every pair against the root it asked for.
    Outboard {
        size: u64,
        bytes: Vec<u8>,
    },
    /// The refusal of a [`Message::GetOutboard`], for the same reasons as a block request's.
    OutboardRefused {
        reason: BlocksRefusal,
    },
    /// `syncroh/4` only. [`Message::GetBlocks`] for the content the requester's index holds at
    /// `path`, answered the same way.
    GetPathBlocks {
        folder: String,
        path: NfcPath,
        content: [u8; 32],
        ranges: Vec<(u64, u64)>,
    },
    /// `syncroh/4` only. [`Message::GetOutboard`] for the content the requester's index holds
    /// at `path`, answered the same way.
    GetPathOutboard {
        folder: String,
        path: NfcPath,
        content: [u8; 32],
    },
}

impl Message {
    /// A batch answering a [`Message::RequestBatches`].
    pub fn answer_batch(batch: SignedBatch) -> Message {
        match BaseChunk::of(&batch) {
            Some(chunk) => Message::BaseBatch(Box::new(chunk)),
            None => Message::Batch(batch),
        }
    }

    /// A batch sent unasked.
    pub fn pushed_batch(batch: SignedBatch) -> Message {
        match BaseChunk::of(&batch) {
            Some(chunk) => Message::PushedBaseBatch(Box::new(chunk)),
            None => Message::PushedBatch(batch),
        }
    }
}

/// The size limit of the message whose encoding starts with `tag`. Unknown tags get the
/// smallest limit; decoding then rejects them.
pub fn frame_limit(tag: u8) -> usize {
    match tag {
        // LogEntries, Batch, Blocks, PushedBatch, Proposal, BaseBatch, PushedBaseBatch, Outboard
        3 | 6 | 9 | 12 | 13 | 15 | 16 | 18 => MAX_FRAME,
        2 | 5 | 14 => MEDIUM_FRAME, // LogRequest, RequestBatches, Ack
        _ => SMALL_FRAME,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum BlocksRefusal {
    #[error("the peer may not read this folder")]
    Denied,
    #[error("the peer does not hold this content")]
    NotFound,
    /// The file changed or could not be read while it was served.
    #[error("the peer could not serve this content")]
    Unavailable,
    #[error("the request was malformed")]
    BadRequest,
    /// The peer is fetching this content itself; ask again later.
    #[error("the peer is still fetching this content")]
    Fetching,
}

/// The per-connection proof of the device key (decision 9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub protocol: u16,
    /// The signer's ML-DSA-87 key, since the spec holds only fingerprints.
    pub device_key: PublicKey,
    pub transcript_sig: Signature,
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame of {len} bytes is over the {limit} byte limit for its message")]
    TooLarge { len: usize, limit: usize },
    #[error("empty frame")]
    Empty,
    #[error("the stream ended inside a frame")]
    Truncated,
    #[error("reading a frame")]
    Read(#[source] ReadError),
    #[error("the peer sent nothing for {0:?}")]
    Idle(Duration),
    #[error("writing a frame")]
    Write(#[source] WriteError),
    #[error("encoding a message")]
    Encode(#[source] postcard::Error),
    #[error("decoding a message")]
    Decode(#[source] postcard::Error),
}

/// Encodes one message as a frame, refusing one over its limit.
pub fn encode_frame(message: &Message) -> Result<Vec<u8>, FrameError> {
    encode_frame_with(message, frame_limit)
}

/// Encodes any postcard value as a frame, refusing one over the limit `limit` gives for its
/// first byte.
pub(crate) fn encode_frame_with<T: Serialize>(
    value: &T,
    limit: impl Fn(u8) -> usize,
) -> Result<Vec<u8>, FrameError> {
    let body = postcard::to_allocvec(value).map_err(FrameError::Encode)?;
    let limit = limit(*body.first().ok_or(FrameError::Empty)?);
    if body.len() > limit {
        return Err(FrameError::TooLarge {
            len: body.len(),
            limit,
        });
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

pub async fn write_frame(send: &mut SendStream, message: &Message) -> Result<(), FrameError> {
    let frame = encode_frame(message)?;
    send.write_all(&frame).await.map_err(FrameError::Write)
}

/// The next message, or `None` when the stream finished cleanly between frames. The length is
/// checked against [`MAX_FRAME`], then against the message's own limit after its first byte,
/// before the rest of the body is read.
pub async fn read_frame(recv: &mut RecvStream) -> Result<Option<Message>, FrameError> {
    read_frame_within(recv, frame_limit, None).await
}

/// [`read_frame`], failing once the peer sends nothing for `idle`: a slow stream may take
/// longer than `idle` for the whole frame as long as bytes keep arriving.
pub(crate) async fn read_frame_idle(
    recv: &mut RecvStream,
    idle: Duration,
) -> Result<Option<Message>, FrameError> {
    read_frame_within(recv, frame_limit, Some(idle)).await
}

/// [`read_frame`] for any postcard value, with `limit` giving the size limit for a body's
/// first byte; no limit may exceed [`MAX_FRAME`].
pub(crate) async fn read_frame_with<T: for<'de> Deserialize<'de>>(
    recv: &mut RecvStream,
    limit: impl Fn(u8) -> usize,
) -> Result<Option<T>, FrameError> {
    read_frame_within(recv, limit, None).await
}

async fn read_frame_within<T: for<'de> Deserialize<'de>>(
    recv: &mut RecvStream,
    limit: impl Fn(u8) -> usize,
    idle: Option<Duration>,
) -> Result<Option<T>, FrameError> {
    let mut header = [0u8; 4];
    match read_step(recv, &mut header, idle).await? {
        Ok(()) => {}
        Err(ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(error) => return Err(read_error(error)),
    }
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge {
            len,
            limit: MAX_FRAME,
        });
    }
    if len == 0 {
        return Err(FrameError::Empty);
    }
    let mut tag = [0u8; 1];
    read_step(recv, &mut tag, idle).await?.map_err(read_error)?;
    let limit = limit(tag[0]);
    if len > limit {
        return Err(FrameError::TooLarge { len, limit });
    }
    // Grown as bytes arrive, so a header announcing a large frame costs nothing until the
    // peer actually sends that much.
    let mut body = Vec::with_capacity(len.min(READ_STEP));
    body.push(tag[0]);
    while body.len() < len {
        let start = body.len();
        body.resize(start + (len - start).min(READ_STEP), 0);
        read_step(recv, &mut body[start..], idle)
            .await?
            .map_err(read_error)?;
    }
    postcard::from_bytes(&body)
        .map(Some)
        .map_err(FrameError::Decode)
}

/// How much more of a frame body is allocated at a time.
const READ_STEP: usize = 64 * 1024;

/// Fills `buf`, within `idle` when given.
async fn read_step(
    recv: &mut RecvStream,
    buf: &mut [u8],
    idle: Option<Duration>,
) -> Result<Result<(), ReadExactError>, FrameError> {
    let read = recv.read_exact(buf);
    match idle {
        None => Ok(read.await),
        Some(idle) => tokio::time::timeout(idle, read)
            .await
            .map_err(|_| FrameError::Idle(idle)),
    }
}

fn read_error(error: ReadExactError) -> FrameError {
    match error {
        ReadExactError::FinishedEarly(_) => FrameError::Truncated,
        ReadExactError::ReadError(error) => FrameError::Read(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`frame_limit`] matches tags by index; this pins each variant to its intended limit.
    #[test]
    fn frame_limits_follow_variant_order() {
        let kinds = [
            (Message::LogHeads { heads: vec![] }, SMALL_FRAME),
            (Message::LogRequest { have: None }, MEDIUM_FRAME),
            (Message::LogEntries { entries: vec![] }, MAX_FRAME),
            (Message::LogEnd, SMALL_FRAME),
            (
                Message::RequestBatches(BatchRequest {
                    folder: String::new(),
                    seen: Default::default(),
                }),
                MEDIUM_FRAME,
            ),
            (
                Message::BatchesDone {
                    folder: String::new(),
                    denied: false,
                },
                SMALL_FRAME,
            ),
            (
                Message::GetBlocks {
                    folder: String::new(),
                    content: [0; 32],
                    ranges: vec![],
                },
                SMALL_FRAME,
            ),
            (
                Message::Blocks {
                    ranges: vec![],
                    encoded: vec![],
                },
                MAX_FRAME,
            ),
            (Message::BlocksEnd, SMALL_FRAME),
            (Message::BlocksRefused(BlocksRefusal::Denied), SMALL_FRAME),
            (
                Message::GetOutboard {
                    folder: String::new(),
                    content: [0; 32],
                },
                SMALL_FRAME,
            ),
            (
                Message::Outboard {
                    size: 0,
                    bytes: vec![],
                },
                MAX_FRAME,
            ),
            (
                Message::OutboardRefused {
                    reason: BlocksRefusal::NotFound,
                },
                SMALL_FRAME,
            ),
            (
                Message::GetPathBlocks {
                    folder: String::new(),
                    path: NfcPath::parse("a").unwrap(),
                    content: [0; 32],
                    ranges: vec![],
                },
                SMALL_FRAME,
            ),
            (
                Message::GetPathOutboard {
                    folder: String::new(),
                    path: NfcPath::parse("a").unwrap(),
                    content: [0; 32],
                },
                SMALL_FRAME,
            ),
        ];
        for (message, limit) in kinds {
            let body = postcard::to_allocvec(&message).unwrap();
            assert_eq!(frame_limit(body[0]), limit, "{message:?}");
        }
        // Hello is tag 0, Batch tag 6, PushedBatch tag 12, Proposal tag 13 and Ack tag 14;
        // they need keys to build, so only their tags are checked.
        assert_eq!(frame_limit(0), SMALL_FRAME);
        assert_eq!(frame_limit(6), MAX_FRAME);
        assert_eq!(frame_limit(12), MAX_FRAME);
        assert_eq!(frame_limit(13), MAX_FRAME);
        assert_eq!(frame_limit(14), MEDIUM_FRAME);
        // The path-naming requests of `syncroh/4` follow the outboard messages.
        assert_eq!(frame_limit(20), SMALL_FRAME);
        assert_eq!(frame_limit(21), SMALL_FRAME);
    }

    /// Older versions keep their ALPN, which is also their exporter label, and their hello
    /// version, so devices from before `syncroh/4` still connect; each version offers itself
    /// and the one before (decision 43).
    #[test]
    fn older_versions_keep_their_names() {
        let named = [
            (Version::V2, b"syncroh/2", 2),
            (Version::V3, b"syncroh/3", 3),
            (Version::V4, b"syncroh/4", 4),
        ];
        for (version, alpn, number) in named {
            assert_eq!(version.alpn(), alpn);
            assert_eq!(version.number(), number);
            assert_eq!(Version::from_alpn(alpn), Some(version));
        }
        assert_eq!(Version::from_alpn(b"syncroh/1"), None);
        assert_eq!(Version::from_alpn(b"syncroh/5"), None);
        assert_eq!(Version::V2.alpns(), vec![b"syncroh/2".to_vec()]);
        assert_eq!(
            Version::V3.alpns(),
            vec![b"syncroh/3".to_vec(), b"syncroh/2".to_vec()]
        );
        assert_eq!(
            Version::CURRENT.alpns(),
            vec![b"syncroh/4".to_vec(), b"syncroh/3".to_vec()]
        );
        assert_eq!(PROTOCOL_VERSION, 4);
        assert!(!Version::V2.has_outboards());
        assert!(Version::V3.has_outboards() && Version::V4.has_outboards());
        assert!(!Version::V2.names_paths() && !Version::V3.names_paths());
        assert!(Version::V4.names_paths());
    }

    /// The first batch of a base travels as `BaseBatch` (tag 15) or `PushedBaseBatch` (tag 16),
    /// both with the largest limit, like the batches they stand for.
    #[test]
    fn base_batches_have_the_batch_limit() {
        use syncroh_core::crypto::{Seed, SigningKey};
        use syncroh_core::index::BaseInfo;

        let key = SigningKey::from_seed(&Seed::from_bytes(&[3; 32]), "device").unwrap();
        let cluster = key.public().fingerprint();
        let base = BaseInfo {
            replaced_epoch: 4,
            final_seq: 9,
            records: 0,
        };
        let batch =
            SignedBatch::sign_base(&key, &cluster, "photos".to_owned(), vec![], base).unwrap();
        let tagged = [
            (Message::answer_batch(batch.clone()), 15),
            (Message::pushed_batch(batch), 16),
        ];
        for (message, tag) in tagged {
            let body = postcard::to_allocvec(&message).unwrap();
            assert_eq!(body[0], tag, "{message:?}");
            assert_eq!(frame_limit(tag), MAX_FRAME);
        }
    }
}
