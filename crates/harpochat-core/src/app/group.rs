// SPDX-License-Identifier: Apache-2.0
//! Group envelopes. A group has a 32-byte secret and a 16-byte id (`gid`);
//! each member has a rank (`u8`) and an Ed25519 signing key, and the group a
//! generation (`u32`), bumped at each change of members.
//!
//! ```text
//! box               = hkdf(secret, gid, "calc-grp-box-v1")
//! envelope key      = hkdf(secret, gid, "calc-grp-env-v1")
//! subscriber token  = hkdf(seed, box, "calc-grp-sub-v1", 16)
//! blob              = seal(envelope key, pad(kind (1..=255) ‖ content), "calc-grp-v1")
//!
//! contents (gen = generation, u32 BE; sig = Ed25519 of the member, 64 bytes):
//! SESSION   rank ‖ len (u16 BE) ‖ Megolm key ‖ sig("calc-grp-sess-v1" ‖ gid ‖ gen ‖ rank ‖ key)
//! RECOG     rank ‖ 64 codes of 8 bytes ‖ sig("calc-grp-recog-v1" ‖ gid ‖ gen ‖ rank ‖ codes)
//!           code of a contact = HMAC(hkdf(direction key, "", "calc-recog-v1"), gid)[..8]
//!           (the real codes, filled up with random ones, shuffled)
//! LEAVE     rank ‖ sig("calc-grp-leave-v1" ‖ gid ‖ gen ‖ rank)
//! TRANSFER  from ‖ to ‖ sig("calc-grp-transfer-v1" ‖ gid ‖ gen ‖ from ‖ to)
//! MSG       rank ‖ Megolm message                 (no signature: Megolm signs)
//! ```
//!
//! The kind numbers belong to the app: this module takes them as given.
//! The first byte of every content is the sender's rank, so the app can
//! look up the signing key before verifying.

use ed25519_dalek::{Signer, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{hkdf, hmac_sha256, open as aead_open, pad, seal_with as aead_seal, unpad, NONCE_LEN};
use crate::keys::random_bytes;
use crate::{CoreError, Result};

/// Codes in a RECOG content.
pub const RECOG_CODES: usize = 64;
/// Bytes per RECOG code.
pub const RECOG_CODE_LEN: usize = 8;
/// Ed25519 signature length.
pub const SIG_LEN: usize = 64;

const AAD: &[u8] = b"calc-grp-v1";
const SESS: &[u8] = b"calc-grp-sess-v1";
const RECOG: &[u8] = b"calc-grp-recog-v1";
const LEAVE: &[u8] = b"calc-grp-leave-v1";
const TRANSFER: &[u8] = b"calc-grp-transfer-v1";

/// A RECOG code.
pub type RecogCode = [u8; RECOG_CODE_LEN];

/// Keys of a group.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GroupKeys {
    /// Mailbox secret of the group.
    pub group_box: [u8; 32],
    /// Envelope key.
    pub envelope_key: [u8; 32],
}

/// Keys of a group from its secret and id.
pub fn keys(secret: &[u8; 32], gid: &[u8; 16]) -> GroupKeys {
    GroupKeys {
        group_box: *hkdf(secret, gid, "calc-grp-box-v1"),
        envelope_key: *hkdf(secret, gid, "calc-grp-env-v1"),
    }
}

/// Subscriber token of a member: `hkdf(seed, box, "calc-grp-sub-v1", 16)`.
pub fn subscriber_token(seed: &[u8], group_box: &[u8; 32]) -> [u8; 16] {
    *hkdf(seed, group_box, "calc-grp-sub-v1")
}

/// Seal a group blob under the given nonce (test vectors). `Malformed` if
/// `kind` is 0.
pub fn seal_with(
    envelope_key: &[u8; 32],
    kind: u8,
    content: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    if kind == 0 {
        return Err(CoreError::Malformed);
    }
    let mut pt = Zeroizing::new(Vec::with_capacity(1 + content.len()));
    pt.push(kind);
    pt.extend_from_slice(content);
    Ok(aead_seal(envelope_key, nonce, &pad(&pt)?, AAD))
}

/// Seal a group blob under a fresh random nonce.
pub fn seal(envelope_key: &[u8; 32], kind: u8, content: &[u8]) -> Result<Vec<u8>> {
    seal_with(envelope_key, kind, content, &random_bytes())
}

/// Open a group blob: its kind and content. `Malformed` if empty inside.
pub fn open(envelope_key: &[u8; 32], blob: &[u8]) -> Result<(u8, Vec<u8>)> {
    let pt = unpad(&aead_open(envelope_key, blob, AAD)?)?;
    let (&kind, content) = pt.split_first().ok_or(CoreError::Malformed)?;
    Ok((kind, content.to_vec()))
}

/// Ed25519 public key of a signing seed.
pub fn signing_public(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// Ed25519 (RFC 8032, pure) signature of `msg`, deterministic.
pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; SIG_LEN] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .sign(msg)
        .to_bytes()
}

/// Verify an Ed25519 signature (strict: rejects small-order keys and
/// non-canonical signatures).
pub fn verify(public: &[u8; 32], msg: &[u8], sig: &[u8]) -> Result<()> {
    let sig: [u8; SIG_LEN] = sig.try_into().map_err(|_| CoreError::Malformed)?;
    VerifyingKey::from_bytes(public)
        .and_then(|vk| vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&sig)))
        .map_err(|_| CoreError::BadSignature)
}

/// `label ‖ gid ‖ generation (u32 BE) ‖ parts…`
fn signed(label: &[u8], gid: &[u8; 16], generation: u32, parts: &[&[u8]]) -> Vec<u8> {
    let mut m = [label, gid, &generation.to_be_bytes()].concat();
    for p in parts {
        m.extend_from_slice(p);
    }
    m
}

/// Split `content` into its body and trailing signature, verifying it
/// over `label ‖ gid ‖ generation ‖ to_sign(body)`.
fn verified<'a>(
    content: &'a [u8],
    label: &[u8],
    gid: &[u8; 16],
    generation: u32,
    signer: &[u8; 32],
) -> Result<&'a [u8]> {
    if content.len() < 1 + SIG_LEN {
        return Err(CoreError::Malformed);
    }
    let (body, sig) = content.split_at(content.len() - SIG_LEN);
    verify(signer, &signed(label, gid, generation, &[body]), sig)?;
    Ok(body)
}

/// SESSION content: a member hands out its Megolm session key.
pub fn session_content(
    seed: &[u8; 32],
    gid: &[u8; 16],
    generation: u32,
    rank: u8,
    megolm_key: &[u8],
) -> Result<Vec<u8>> {
    let len = u16::try_from(megolm_key.len()).map_err(|_| CoreError::TooLarge)?;
    let sig = sign(seed, &signed(SESS, gid, generation, &[&[rank], megolm_key]));
    Ok([&[rank][..], &len.to_be_bytes(), megolm_key, &sig].concat())
}

/// Verify a SESSION content against the signing key of its rank (its first
/// byte): the rank and the Megolm session key.
pub fn session_verify(
    content: &[u8],
    gid: &[u8; 16],
    generation: u32,
    signer: &[u8; 32],
) -> Result<(u8, Vec<u8>)> {
    // The signature covers rank ‖ key, not the length field: check that
    // the length matches, then verify over rank ‖ key.
    if content.len() < 3 + SIG_LEN {
        return Err(CoreError::Malformed);
    }
    let rank = content[0];
    let len = usize::from(u16::from_be_bytes([content[1], content[2]]));
    if content.len() != 3 + len + SIG_LEN {
        return Err(CoreError::Malformed);
    }
    let key = &content[3..3 + len];
    let sig = &content[3 + len..];
    verify(signer, &signed(SESS, gid, generation, &[&[rank], key]), sig)?;
    Ok((rank, key.to_vec()))
}

/// RECOG code of a contact for this group, from the direction key of the
/// pair: `HMAC(hkdf(key, "", "calc-recog-v1"), gid)`, first 8 bytes.
pub fn recog_code(direction_key: &[u8; 32], gid: &[u8; 16]) -> RecogCode {
    let k = hkdf::<32>(direction_key, &[], "calc-recog-v1");
    hmac_sha256(&*k, gid)[..RECOG_CODE_LEN]
        .try_into()
        .expect("8 bytes")
}

/// Uniform in `0..n` (rejection sampling, no modulo bias).
fn uniform(n: u32) -> u32 {
    let zone = u32::MAX - u32::MAX % n;
    loop {
        let r = u32::from_be_bytes(random_bytes());
        if r < zone {
            return r % n;
        }
    }
}

/// RECOG content: the codes of the contacts the member recognises, filled
/// up to [`RECOG_CODES`] with random ones and shuffled. `TooLarge` above 64.
pub fn recog_content(
    seed: &[u8; 32],
    gid: &[u8; 16],
    generation: u32,
    rank: u8,
    codes: &[RecogCode],
) -> Result<Vec<u8>> {
    if codes.len() > RECOG_CODES {
        return Err(CoreError::TooLarge);
    }
    let mut all = codes.to_vec();
    while all.len() < RECOG_CODES {
        all.push(random_bytes());
    }
    for i in (1..all.len()).rev() {
        let j = uniform(u32::try_from(i + 1).expect("≤ 64")) as usize;
        all.swap(i, j);
    }
    let flat = all.concat();
    let sig = sign(seed, &signed(RECOG, gid, generation, &[&[rank], &flat]));
    Ok([&[rank][..], &flat, &sig].concat())
}

/// Verify a RECOG content: the rank and the 64 codes (real and random
/// alike: look yours up with [`recog_code`]).
pub fn recog_verify(
    content: &[u8],
    gid: &[u8; 16],
    generation: u32,
    signer: &[u8; 32],
) -> Result<(u8, Vec<RecogCode>)> {
    if content.len() != 1 + RECOG_CODES * RECOG_CODE_LEN + SIG_LEN {
        return Err(CoreError::Malformed);
    }
    let body = verified(content, RECOG, gid, generation, signer)?;
    let (codes, _) = body[1..].as_chunks::<RECOG_CODE_LEN>();
    Ok((body[0], codes.to_vec()))
}

/// LEAVE content: the member leaves the group.
pub fn leave_content(seed: &[u8; 32], gid: &[u8; 16], generation: u32, rank: u8) -> Vec<u8> {
    let sig = sign(seed, &signed(LEAVE, gid, generation, &[&[rank]]));
    [&[rank][..], &sig].concat()
}

/// Verify a LEAVE content: the rank leaving.
pub fn leave_verify(
    content: &[u8],
    gid: &[u8; 16],
    generation: u32,
    signer: &[u8; 32],
) -> Result<u8> {
    if content.len() != 1 + SIG_LEN {
        return Err(CoreError::Malformed);
    }
    Ok(verified(content, LEAVE, gid, generation, signer)?[0])
}

/// TRANSFER content: rank `from` hands its role over to rank `to`.
pub fn transfer_content(
    seed: &[u8; 32],
    gid: &[u8; 16],
    generation: u32,
    from: u8,
    to: u8,
) -> Vec<u8> {
    let sig = sign(seed, &signed(TRANSFER, gid, generation, &[&[from, to]]));
    [&[from, to][..], &sig].concat()
}

/// Verify a TRANSFER content, signed by rank `from` (its first byte):
/// `(from, to)`.
pub fn transfer_verify(
    content: &[u8],
    gid: &[u8; 16],
    generation: u32,
    signer: &[u8; 32],
) -> Result<(u8, u8)> {
    if content.len() != 2 + SIG_LEN {
        return Err(CoreError::Malformed);
    }
    let body = verified(content, TRANSFER, gid, generation, signer)?;
    Ok((body[0], body[1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GID: [u8; 16] = [0xD0; 16];
    const SEED: [u8; 32] = [5; 32];

    #[test]
    fn blob_round_trip_and_refusals() {
        let k = keys(&[1; 32], &GID);
        let blob = seal(&k.envelope_key, 4, b"content").unwrap();
        assert_eq!(
            open(&k.envelope_key, &blob).unwrap(),
            (4, b"content".to_vec())
        );
        assert_eq!(
            seal(&k.envelope_key, 0, b"x").err(),
            Some(CoreError::Malformed)
        );
        // A contact envelope under the same key is refused (other AAD).
        let contact = super::super::contact_seal(&k.envelope_key, 4, b"content").unwrap();
        assert_eq!(
            open(&k.envelope_key, &contact).err(),
            Some(CoreError::BadSignature)
        );
        let empty = aead_seal(&k.envelope_key, &[0; 12], &pad(&[]).unwrap(), AAD);
        assert_eq!(
            open(&k.envelope_key, &empty).err(),
            Some(CoreError::Malformed)
        );
    }

    #[test]
    fn contents_verify_only_for_their_group_generation_and_signer() {
        let pk = signing_public(&SEED);
        let other = signing_public(&[6; 32]);
        let s = session_content(&SEED, &GID, 7, 3, &[9; 50]).unwrap();
        assert_eq!(session_verify(&s, &GID, 7, &pk).unwrap(), (3, vec![9; 50]));
        assert_eq!(
            session_verify(&s, &GID, 8, &pk).err(),
            Some(CoreError::BadSignature)
        );
        assert_eq!(
            session_verify(&s, &[0; 16], 7, &pk).err(),
            Some(CoreError::BadSignature)
        );
        assert_eq!(
            session_verify(&s, &GID, 7, &other).err(),
            Some(CoreError::BadSignature)
        );
        assert_eq!(
            session_verify(&s[..60], &GID, 7, &pk).err(),
            Some(CoreError::Malformed)
        );

        let l = leave_content(&SEED, &GID, 7, 3);
        assert_eq!(leave_verify(&l, &GID, 7, &pk), Ok(3));
        assert_eq!(
            leave_verify(&l, &GID, 6, &pk).err(),
            Some(CoreError::BadSignature)
        );

        let t = transfer_content(&SEED, &GID, 7, 0, 3);
        assert_eq!(transfer_verify(&t, &GID, 7, &pk), Ok((0, 3)));
        let mut swapped = t.clone();
        swapped.swap(0, 1);
        assert_eq!(
            transfer_verify(&swapped, &GID, 7, &pk).err(),
            Some(CoreError::BadSignature)
        );
    }

    #[test]
    fn recog_hides_the_real_codes_among_random_ones() {
        let pk = signing_public(&SEED);
        let mine = recog_code(&[7; 32], &GID);
        assert_ne!(mine, recog_code(&[7; 32], &[1; 16]));
        let c = recog_content(&SEED, &GID, 7, 2, &[mine]).unwrap();
        let (rank, codes) = recog_verify(&c, &GID, 7, &pk).unwrap();
        assert_eq!((rank, codes.len()), (2, RECOG_CODES));
        assert!(codes.contains(&mine));
        assert_eq!(
            recog_content(&SEED, &GID, 7, 2, &[mine; 65]).err(),
            Some(CoreError::TooLarge)
        );
        // Shuffled: over 20 contents, our code does not always sit first.
        let firsts = (0..20)
            .filter(|_| {
                let c = recog_content(&SEED, &GID, 7, 2, &[mine]).unwrap();
                c[1..9] == mine
            })
            .count();
        assert!(firsts < 20);
    }
}
