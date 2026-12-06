// SPDX-License-Identifier: Apache-2.0
//! End-to-end formats of the Android app: pairing, contact envelopes and
//! group envelopes. They moved here in v0.6.0 from the app's Kotlin code so
//! that a single implementation remains. They are **byte for byte** those of
//! the app before the move, so existing contacts keep working; the vectors in
//! `tests/data/app-crypto-vectors.json` come from the Kotlin code.
//!
//! The nodes never see these formats: they are inside mailbox blobs.
//!
//! ```text
//! hkdf(ikm, salt, info)   HKDF-SHA256, 32 bytes unless stated
//! seal(key, pt, aad)      nonce (12) ‖ AES-256-GCM(key, nonce, pt, aad) ‖ tag (16)
//! pad(d)                  len(d) (u16 BE) ‖ d ‖ zeros, to the smallest bucket − 28
//! ```
//!
//! Every function that draws randomness has a `_with` twin taking it as a
//! parameter, for test vectors only: never reuse a nonce under one key.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::keys::random_bytes;
use crate::{CoreError, Result};

pub mod group;
pub mod pairing;

/// Blob sizes once sealed: a sealed blob is always one of them.
pub const BLOB_BUCKETS: [usize; 4] = [256, 512, 1024, 1400];
/// Nonce length of [`seal`].
pub const NONCE_LEN: usize = 12;
/// Bytes [`seal`] adds: nonce and tag.
pub const SEAL_OVERHEAD: usize = NONCE_LEN + 16;
/// Largest plaintext [`pad`] takes.
pub const MAX_PLAINTEXT: usize = BLOB_BUCKETS[3] - SEAL_OVERHEAD - 2;

const AAD_CONTACT: &[u8] = b"calc-msg-v2";

/// HKDF-SHA256 with `N` bytes of output.
pub(crate) fn hkdf<const N: usize>(ikm: &[u8], salt: &[u8], info: &str) -> Zeroizing<[u8; N]> {
    let mut okm = Zeroizing::new([0u8; N]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info.as_bytes(), okm.as_mut())
        .expect("N is far below 255 × 32");
    okm
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// HMAC-SHA256 of `data` under `key` (any length).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `nonce ‖ AES-256-GCM(key, nonce, plaintext, aad) ‖ tag`.
pub fn seal_with(key: &[u8; 32], nonce: &[u8; NONCE_LEN], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let ct = Aes256Gcm::new(key.into())
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("AES-GCM takes any length below 64 GiB");
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    out
}

/// [`seal_with`] under a fresh random nonce.
pub fn seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    seal_with(key, &random_bytes(), plaintext, aad)
}

/// Open a [`seal`] output. `BadSignature`: wrong key, wrong `aad` or altered.
pub fn open(key: &[u8; 32], blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < SEAL_OVERHEAD {
        return Err(CoreError::Malformed);
    }
    let (nonce, ct) = blob.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("12 bytes");
    Aes256Gcm::new(key.into())
        .decrypt(&Nonce::from(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| CoreError::BadSignature)
}

/// `len(data)` (u16 BE) ‖ `data` ‖ zeros, up to the smallest
/// [`BLOB_BUCKETS`] size − 28 that holds it. `TooLarge` above
/// [`MAX_PLAINTEXT`].
pub fn pad(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let target = BLOB_BUCKETS
        .iter()
        .map(|b| b - SEAL_OVERHEAD)
        .find(|t| data.len() + 2 <= *t)
        .ok_or(CoreError::TooLarge)?;
    let mut out = Zeroizing::new(vec![0u8; target]);
    let len = u16::try_from(data.len()).expect("at most 1370");
    out[..2].copy_from_slice(&len.to_be_bytes());
    out[2..2 + data.len()].copy_from_slice(data);
    Ok(out)
}

/// The data inside a [`pad`] output. `Malformed` if the announced length
/// exceeds what follows. (The trailing bytes are not checked, as in the app
/// before v0.6.0: the AEAD already authenticates them.)
pub fn unpad(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if padded.len() < 2 {
        return Err(CoreError::Malformed);
    }
    let len = usize::from(u16::from_be_bytes([padded[0], padded[1]]));
    padded
        .get(2..2 + len)
        .map(|d| Zeroizing::new(d.to_vec()))
        .ok_or(CoreError::Malformed)
}

/// Seal a message for a contact: `seal(key, pad(olm_type ‖ body),
/// "calc-msg-v2")`, with `key` the direction key of the pair
/// ([`pairing::PairSecrets`]).
pub fn contact_seal_with(
    key: &[u8; 32],
    olm_type: u8,
    body: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let mut pt = Zeroizing::new(Vec::with_capacity(1 + body.len()));
    pt.push(olm_type);
    pt.extend_from_slice(body);
    Ok(seal_with(key, nonce, &pad(&pt)?, AAD_CONTACT))
}

/// [`contact_seal_with`] under a fresh random nonce.
pub fn contact_seal(key: &[u8; 32], olm_type: u8, body: &[u8]) -> Result<Vec<u8>> {
    contact_seal_with(key, olm_type, body, &random_bytes())
}

/// Open a contact message: its Olm type and body. `BadSignature`: not
/// sealed under `key`; `Malformed`: fewer than 2 bytes inside.
pub fn contact_open(key: &[u8; 32], blob: &[u8]) -> Result<(u8, Vec<u8>)> {
    let pt = unpad(&open(key, blob, AAD_CONTACT)?)?;
    if pt.len() < 2 {
        return Err(CoreError::Malformed);
    }
    Ok((pt[0], pt[1..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_picks_the_smallest_bucket() {
        for (n, padded) in [(0, 228), (226, 228), (227, 484), (484, 996), (1370, 1372)] {
            let p = pad(&vec![7; n]).unwrap();
            assert_eq!(p.len(), padded, "{n} bytes");
            assert_eq!(*unpad(&p).unwrap(), vec![7; n]);
            assert!(BLOB_BUCKETS.contains(&(p.len() + SEAL_OVERHEAD)));
        }
        assert_eq!(pad(&[0; 1371]).err(), Some(CoreError::TooLarge));
        assert_eq!(MAX_PLAINTEXT, 1370);
    }

    #[test]
    fn unpad_refuses_a_length_beyond_the_data() {
        assert_eq!(unpad(&[0, 3, 1, 2]).err(), Some(CoreError::Malformed));
        assert_eq!(unpad(&[0]).err(), Some(CoreError::Malformed));
        assert_eq!(*unpad(&[0, 2, 1, 2]).unwrap(), vec![1, 2]);
    }

    #[test]
    fn contact_round_trip_and_refusals() {
        let key = [3; 32];
        let blob = contact_seal(&key, 1, b"hello").unwrap();
        assert_eq!(blob.len(), 256);
        assert_eq!(contact_open(&key, &blob).unwrap(), (1, b"hello".to_vec()));
        assert_eq!(
            contact_open(&[4; 32], &blob).err(),
            Some(CoreError::BadSignature)
        );
        let mut altered = blob.clone();
        altered[40] ^= 1;
        assert_eq!(
            contact_open(&key, &altered).err(),
            Some(CoreError::BadSignature)
        );
        // Another format's AAD: refused.
        let other = seal(&key, &pad(b"\x01hello").unwrap(), b"calc-grp-v1");
        assert_eq!(
            contact_open(&key, &other).err(),
            Some(CoreError::BadSignature)
        );
        // An Olm type with no body.
        let empty = contact_seal(&key, 1, b"").unwrap();
        assert_eq!(contact_open(&key, &empty).err(), Some(CoreError::Malformed));
    }
}
