// SPDX-License-Identifier: Apache-2.0
//! Attachments (see `harpochat_core::attachment`): a media file padded to a
//! fixed bucket and sealed into equal chunks, each the blob of one `Large`
//! PUT into a mailbox of its own.

use harpochat_core::attachment::{self, Bucket};
use harpochat_core::link::SizeClass;
use harpochat_core::sphinx;

use crate::{fixed, FfiResult};

/// Fixed size a media file is padded to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AttachmentBucket {
    /// Up to 256 KiB.
    K256,
    /// Up to 1 MiB.
    M1,
    /// Up to 4 MiB (the ceiling).
    M4,
}

impl From<AttachmentBucket> for Bucket {
    fn from(b: AttachmentBucket) -> Self {
        match b {
            AttachmentBucket::K256 => Bucket::K256,
            AttachmentBucket::M1 => Bucket::M1,
            AttachmentBucket::M4 => Bucket::M4,
        }
    }
}

impl From<Bucket> for AttachmentBucket {
    fn from(b: Bucket) -> Self {
        match b {
            Bucket::K256 => AttachmentBucket::K256,
            Bucket::M1 => AttachmentBucket::M1,
            Bucket::M4 => AttachmentBucket::M4,
        }
    }
}

/// A sealed media file.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SealedAttachment {
    /// Fresh random key (32 bytes): goes in the E2EE message, never to a node.
    pub key: Vec<u8>,
    /// Chunks in index order, all [`AttachmentSizes::chunk_blob`] bytes.
    pub chunks: Vec<Vec<u8>>,
}

/// Fixed sizes of the attachment format.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttachmentSizes {
    /// Plaintext bytes per chunk.
    pub chunk_plaintext: u32,
    /// Header bytes at the start of every chunk (version, bucket, index):
    /// the `head_len` of a FETCH that only checks which chunks are held.
    pub chunk_header: u32,
    /// Length of every chunk (one `Large` PUT blob).
    pub chunk_blob: u32,
    /// Largest blob of one `Large` PUT.
    pub large_put_blob_max: u32,
    /// Largest blob of one `Small` PUT.
    pub small_put_blob_max: u32,
}

/// Fixed sizes of the attachment format.
#[uniffi::export]
pub fn attachment_sizes() -> AttachmentSizes {
    AttachmentSizes {
        chunk_plaintext: attachment::CHUNK_LEN as u32,
        chunk_header: attachment::CHUNK_HEADER_LEN as u32,
        chunk_blob: attachment::CHUNK_BLOB_LEN as u32,
        large_put_blob_max: sphinx::max_put_blob_len(SizeClass::Large) as u32,
        small_put_blob_max: sphinx::max_put_blob_len(SizeClass::Small) as u32,
    }
}

/// Largest file a bucket holds, in bytes.
#[uniffi::export]
pub fn attachment_bucket_capacity(bucket: AttachmentBucket) -> u64 {
    Bucket::from(bucket).capacity() as u64
}

/// Smallest bucket holding `len` bytes, or `None` above 4 MiB.
#[uniffi::export]
pub fn attachment_bucket_for(len: u64) -> Option<AttachmentBucket> {
    usize::try_from(len)
        .ok()
        .and_then(Bucket::for_len)
        .map(Into::into)
}

/// Chunks (and so `Large` PUTs per replica) of a `len`-byte file in
/// `bucket`: fixed per bucket (9, 33, 132). `TooLarge` if it does not fit.
#[uniffi::export]
pub fn attachment_chunk_count(len: u64, bucket: AttachmentBucket) -> FfiResult<u32> {
    let b = Bucket::from(bucket);
    if usize::try_from(len).map_or(true, |l| l > b.capacity()) {
        return Err(crate::FfiError::TooLarge);
    }
    Ok(b.chunk_count() as u32)
}

/// Pad `plaintext` to `bucket` and seal it under a fresh random key.
#[uniffi::export]
pub fn attachment_seal(
    plaintext: Vec<u8>,
    bucket: AttachmentBucket,
) -> FfiResult<SealedAttachment> {
    let (key, chunks) = attachment::seal(&plaintext, bucket.into())?;
    Ok(SealedAttachment {
        key: key.to_vec(),
        chunks,
    })
}

/// Open a file from all its chunks, in any order. `Malformed`: a chunk is
/// missing, duplicated or foreign, or the padding is wrong; `BadSignature`:
/// a chunk was altered or moved, or the key is wrong.
#[uniffi::export]
pub fn attachment_open(key: Vec<u8>, chunks: Vec<Vec<u8>>) -> FfiResult<Vec<u8>> {
    Ok(attachment::open(&fixed::<32>(&key)?, &chunks)?)
}

/// Index of a chunk, from its header (no key needed): to sort a download
/// or follow its progress. Takes a whole chunk or its first 4 bytes alone,
/// as a FETCH built with `buildFetchHead(keys, 4, ...)` returns them (E28).
#[uniffi::export]
pub fn attachment_chunk_index(chunk: Vec<u8>) -> FfiResult<u32> {
    Ok(u32::from(attachment::header_of(&chunk)?.1))
}
