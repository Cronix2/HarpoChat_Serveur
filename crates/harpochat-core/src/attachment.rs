// SPDX-License-Identifier: Apache-2.0
//! Attachments: a media file sealed into fixed-size chunks, each one the
//! blob of one `Large` PUT into a mailbox of its own (spec §8, "gros
//! contenus").
//!
//! The file is padded to a fixed **bucket** (256 KiB, 1 MiB or 4 MiB), so
//! the nodes and the network only ever see the bucket, never the exact
//! size. Every chunk then has the same length ([`CHUNK_BLOB_LEN`]).
//!
//! ```text
//! padded  = len (u32 BE) ‖ plaintext ‖ zeros          → chunk_count × CHUNK_LEN bytes
//! chunk i = v (1) ‖ bucket (1) ‖ i (u16 BE) ‖ AES-256-GCM(key, nonce_i, padded[i], aad_i)
//! nonce_i = 0⁸ ‖ i (u32 BE)                 (a fresh random key per file)
//! aad_i   = "att/v1" ‖ bucket ‖ i (u16 BE) ‖ chunk_count (u16 BE)
//! ```
//!
//! Opening needs every chunk, in any order: a missing, duplicated, moved or
//! altered chunk is refused.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

use crate::keys::random_bytes;
use crate::{CoreError, Result};

/// Format version (first byte of every chunk).
pub const VERSION: u8 = 1;
/// Plaintext bytes per chunk.
pub const CHUNK_LEN: usize = 32_000;
/// Chunk header: version, bucket, index.
pub const CHUNK_HEADER_LEN: usize = 4;
/// AES-GCM tag.
pub const TAG_LEN: usize = 16;
/// Length of every chunk (the blob of one `Large` PUT, ≤ 32 120 bytes).
pub const CHUNK_BLOB_LEN: usize = CHUNK_HEADER_LEN + CHUNK_LEN + TAG_LEN;
const AAD_LABEL: &[u8] = b"att/v1";

/// Fixed size a file is padded to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bucket {
    /// Up to 256 KiB (a compressed photo).
    K256,
    /// Up to 1 MiB.
    M1,
    /// Up to 4 MiB (the ceiling).
    M4,
}

impl Bucket {
    /// Every bucket, smallest first.
    pub const ALL: [Bucket; 3] = [Bucket::K256, Bucket::M1, Bucket::M4];

    /// Largest file it holds, in bytes.
    pub const fn capacity(self) -> usize {
        match self {
            Bucket::K256 => 256 * 1024,
            Bucket::M1 => 1024 * 1024,
            Bucket::M4 => 4 * 1024 * 1024,
        }
    }

    /// Chunks of a file in this bucket (always the same number).
    pub const fn chunk_count(self) -> usize {
        (4 + self.capacity()).div_ceil(CHUNK_LEN)
    }

    /// Code in the chunk header.
    pub const fn code(self) -> u8 {
        match self {
            Bucket::K256 => 1,
            Bucket::M1 => 2,
            Bucket::M4 => 3,
        }
    }

    /// Bucket of a header code.
    pub fn from_code(code: u8) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|b| b.code() == code)
            .ok_or(CoreError::Malformed)
    }

    /// Smallest bucket holding `len` bytes, if any (above 4 MiB: none).
    pub fn for_len(len: usize) -> Option<Self> {
        Self::ALL.into_iter().find(|b| len <= b.capacity())
    }
}

fn nonce(i: u16) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[8..].copy_from_slice(&u32::from(i).to_be_bytes());
    n
}

fn aad(bucket: Bucket, i: u16, total: u16) -> Vec<u8> {
    let mut a = AAD_LABEL.to_vec();
    a.push(bucket.code());
    a.extend_from_slice(&i.to_be_bytes());
    a.extend_from_slice(&total.to_be_bytes());
    a
}

fn total_of(bucket: Bucket) -> u16 {
    u16::try_from(bucket.chunk_count()).expect("fewer than 65 536 chunks")
}

/// Seal `plaintext` (at most `bucket.capacity()` bytes) under a fresh
/// random key. Returns the key and the chunks, in index order.
pub fn seal(plaintext: &[u8], bucket: Bucket) -> Result<([u8; 32], Vec<Vec<u8>>)> {
    let key = random_bytes::<32>();
    Ok((key, seal_with_key(&key, plaintext, bucket)?))
}

/// [`seal`] with a given key (test vectors). Never reuse a key.
pub fn seal_with_key(key: &[u8; 32], plaintext: &[u8], bucket: Bucket) -> Result<Vec<Vec<u8>>> {
    if plaintext.len() > bucket.capacity() {
        return Err(CoreError::TooLarge);
    }
    let total = total_of(bucket);
    let mut padded = Zeroizing::new(vec![0u8; usize::from(total) * CHUNK_LEN]);
    let len = u32::try_from(plaintext.len()).map_err(|_| CoreError::TooLarge)?;
    padded[..4].copy_from_slice(&len.to_be_bytes());
    padded[4..4 + plaintext.len()].copy_from_slice(plaintext);
    let cipher = Aes256Gcm::new(key.into());
    padded
        .chunks(CHUNK_LEN)
        .zip(0..total)
        .map(|(part, i)| {
            let ct = cipher
                .encrypt(
                    &Nonce::from(nonce(i)),
                    Payload {
                        msg: part,
                        aad: &aad(bucket, i, total),
                    },
                )
                .map_err(|_| CoreError::Malformed)?;
            let mut blob = Vec::with_capacity(CHUNK_BLOB_LEN);
            blob.push(VERSION);
            blob.push(bucket.code());
            blob.extend_from_slice(&i.to_be_bytes());
            blob.extend_from_slice(&ct);
            Ok(blob)
        })
        .collect()
}

/// Bucket and index of a chunk, from its header (no key needed): to sort
/// chunks, follow a download, or spot a stray blob.
pub fn chunk_header(chunk: &[u8]) -> Result<(Bucket, u16)> {
    if chunk.len() != CHUNK_BLOB_LEN {
        return Err(CoreError::Malformed);
    }
    parse_header(chunk)
}

/// Bucket and index from a whole chunk or from its first
/// [`CHUNK_HEADER_LEN`] bytes alone, as a FETCH with `head` returns them
/// (E28): to see which chunks a mailbox holds without downloading them.
pub fn header_of(bytes: &[u8]) -> Result<(Bucket, u16)> {
    if bytes.len() != CHUNK_HEADER_LEN && bytes.len() != CHUNK_BLOB_LEN {
        return Err(CoreError::Malformed);
    }
    parse_header(bytes)
}

fn parse_header(chunk: &[u8]) -> Result<(Bucket, u16)> {
    if chunk[0] != VERSION {
        return Err(CoreError::UnsupportedVersion);
    }
    let bucket = Bucket::from_code(chunk[1])?;
    let i = u16::from_be_bytes([chunk[2], chunk[3]]);
    if usize::from(i) >= bucket.chunk_count() {
        return Err(CoreError::Malformed);
    }
    Ok((bucket, i))
}

/// Open a sealed file from all its chunks, in any order. `Malformed`: a
/// chunk is missing, duplicated or of another file's bucket, or the
/// padding is wrong; `BadSignature`: a chunk was altered or moved.
pub fn open(key: &[u8; 32], chunks: &[Vec<u8>]) -> Result<Vec<u8>> {
    let first = chunks.first().ok_or(CoreError::Malformed)?;
    let (bucket, _) = chunk_header(first)?;
    let total = total_of(bucket);
    if chunks.len() != usize::from(total) {
        return Err(CoreError::Malformed);
    }
    let mut ordered: Vec<Option<&[u8]>> = vec![None; usize::from(total)];
    for c in chunks {
        let (b, i) = chunk_header(c)?;
        let slot = &mut ordered[usize::from(i)];
        if b != bucket || slot.is_some() {
            return Err(CoreError::Malformed);
        }
        *slot = Some(&c[CHUNK_HEADER_LEN..]);
    }
    let cipher = Aes256Gcm::new(key.into());
    let mut padded = Zeroizing::new(Vec::with_capacity(usize::from(total) * CHUNK_LEN));
    for (i, ct) in (0..total).zip(ordered) {
        let ct = ct.ok_or(CoreError::Malformed)?;
        let part = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(nonce(i)),
                    Payload {
                        msg: ct,
                        aad: &aad(bucket, i, total),
                    },
                )
                .map_err(|_| CoreError::BadSignature)?,
        );
        padded.extend_from_slice(&part);
    }
    let len = u32::from_be_bytes(padded[..4].try_into().expect("4 bytes")) as usize;
    if len > bucket.capacity() || padded[4 + len..].iter().any(|&b| b != 0) {
        return Err(CoreError::Malformed);
    }
    Ok(padded[4..4 + len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{encode, Message, StoredBlob};
    use crate::link::SizeClass;
    use crate::mailbox::{sign_put, MailboxKeys};
    use crate::sphinx::max_message_len;

    #[test]
    fn sizes_are_fixed_and_fit_large_messages() {
        assert_eq!(CHUNK_BLOB_LEN, 32_020);
        assert_eq!(
            Bucket::ALL.map(Bucket::chunk_count),
            [9, 33, 132],
            "chunks per bucket"
        );
        let k = MailboxKeys::derive(&[0; 32], 0);
        let blob = vec![0xAB; CHUNK_BLOB_LEN];
        let put = Message::Put {
            mailbox_id: k.mailbox_id(),
            write_auth: sign_put(&k, &blob, [0; 16]),
            blob: blob.clone(),
        };
        assert!(encode(&put).len() <= max_message_len(SizeClass::Large));
        let reply = Message::FetchResponse {
            blobs: vec![StoredBlob { id: [0; 16], blob }],
            more: true,
        };
        assert!(encode(&reply).len() <= max_message_len(SizeClass::Large));
    }

    #[test]
    fn seal_open_round_trip_in_any_order() {
        for (len, bucket) in [
            (0, Bucket::K256),
            (200_000, Bucket::K256),
            (262_144, Bucket::K256),
            (700_000, Bucket::M1),
        ] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let (key, mut chunks) = seal(&data, bucket).unwrap();
            assert_eq!(chunks.len(), bucket.chunk_count());
            assert!(chunks.iter().all(|c| c.len() == CHUNK_BLOB_LEN));
            chunks.reverse();
            assert_eq!(open(&key, &chunks).unwrap(), data);
        }
        assert_eq!(Bucket::for_len(300_000), Some(Bucket::M1));
        assert_eq!(Bucket::for_len(4 * 1024 * 1024 + 1), None);
        assert_eq!(
            seal(&[0; 262_145], Bucket::K256).err(),
            Some(CoreError::TooLarge)
        );
    }

    #[test]
    fn missing_duplicated_moved_or_altered_chunks_are_refused() {
        let (key, chunks) = seal(b"photo", Bucket::K256).unwrap();
        assert_eq!(open(&key, &chunks[1..]).err(), Some(CoreError::Malformed));
        let mut dup = chunks.clone();
        dup[1] = dup[0].clone();
        assert_eq!(open(&key, &dup).err(), Some(CoreError::Malformed));
        // Chunk 0's ciphertext under chunk 1's index: refused.
        let mut moved = chunks.clone();
        moved[0][2..4].copy_from_slice(&1u16.to_be_bytes());
        moved[1][2..4].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(open(&key, &moved).err(), Some(CoreError::BadSignature));
        let mut altered = chunks.clone();
        altered[3][100] ^= 1;
        assert_eq!(open(&key, &altered).err(), Some(CoreError::BadSignature));
        assert_eq!(open(&[9; 32], &chunks).err(), Some(CoreError::BadSignature));
        // Another bucket's chunk count, or a foreign header.
        let (_, other) = seal(b"x", Bucket::M1).unwrap();
        let mut mixed = chunks.clone();
        mixed[0] = other[0].clone();
        assert_eq!(open(&key, &mixed).err(), Some(CoreError::Malformed));
        assert_eq!(chunk_header(&chunks[4]).unwrap(), (Bucket::K256, 4));
        assert_eq!(
            chunk_header(&chunks[4][..100]).err(),
            Some(CoreError::Malformed)
        );
        // The 4-byte head alone (E28) gives the same answer.
        assert_eq!(
            header_of(&chunks[4][..CHUNK_HEADER_LEN]).unwrap(),
            (Bucket::K256, 4)
        );
        assert_eq!(header_of(&chunks[4]).unwrap(), (Bucket::K256, 4));
        assert_eq!(header_of(&chunks[4][..3]).err(), Some(CoreError::Malformed));
        assert_eq!(header_of(&[1, 0, 0, 9]).err(), Some(CoreError::Malformed));
    }
}
