// SPDX-License-Identifier: Apache-2.0
//! Pairing of two contacts (spec §9). A shows an invitation holding the
//! one-time secret `S`; B answers with a request, A with an acceptance; both
//! compare a 6-digit code, then derive the pair's permanent secrets.
//!
//! ```text
//! salt          = "calc-pair-v1"
//! invite_id     = hex(hkdf(S, salt, "invite-id", 16))
//! request box   = hkdf(S, salt, "request-box")       request key  = hkdf(S, salt, "request-key")
//! response box  = hkdf(S ‖ kB, salt, "response-box") response key = hkdf(S ‖ kB, salt, "response-key")
//! request       = seal(request key,  pad(2 ‖ ePub_B ‖ kB ‖ id_B ‖ otk_B ‖ name_B), "calc-pair-request")
//! acceptance    = seal(response key, pad(2 ‖ ePub_A ‖ id_A ‖ len (u16 BE) ‖ Olm pre-key message ‖ name_A), "calc-pair-accept")
//! code (SAS)    = |i64 BE (hkdf(S ‖ ePub_B ‖ kB ‖ id_B ‖ otk_B, salt, "sas-v2", 8))| mod 10⁶, as "ddd ddd"
//! root          = hkdf(x25519(eph, eph') ‖ ePub_A ‖ ePub_B ‖ id_A ‖ id_B, S, "root-v2")
//! a2b/b2a boxes and keys = hkdf(root, salt, "a2b-box" | "b2a-box" | "a2b-key" | "b2a-key")
//! thread        = hex(hkdf(root, salt, "thread", 16))       (A sends on a2b)
//! ```
//!
//! Names are UTF-8, cut to 64 bytes without splitting a character.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{hex, hkdf, open, pad, seal_with, unpad, NONCE_LEN};
use crate::keys::random_bytes;
use crate::{CoreError, Result};

/// Version byte inside requests and acceptances.
pub const VERSION: u8 = 2;
/// Longest name, in UTF-8 bytes.
pub const MAX_NAME: usize = 64;

const SALT: &[u8] = b"calc-pair-v1";
const AAD_REQUEST: &[u8] = b"calc-pair-request";
const AAD_ACCEPT: &[u8] = b"calc-pair-accept";

/// What the invitation secret `S` gives at once.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct InviteKeys {
    /// Public name of the invitation (32 hex characters).
    pub invite_id: String,
    /// Mailbox secret where B drops its request.
    pub request_box: [u8; 32],
    /// Key of the request.
    pub request_key: [u8; 32],
}

/// Keys of the acceptance, once B's `kB` is known.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ResponseKeys {
    /// Mailbox secret where A drops its acceptance.
    pub response_box: [u8; 32],
    /// Key of the acceptance.
    pub response_key: [u8; 32],
}

/// B's request.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PairRequest {
    /// B's ephemeral X25519 public key.
    pub ephemeral_public: [u8; 32],
    /// B's random `kB`.
    pub k_b: [u8; 32],
    /// B's Olm identity key.
    pub identity: [u8; 32],
    /// B's Olm one-time key.
    pub one_time_key: [u8; 32],
    /// B's name.
    pub name: String,
}

/// A's acceptance.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PairAccept {
    /// A's ephemeral X25519 public key.
    pub ephemeral_public: [u8; 32],
    /// A's Olm identity key.
    pub identity: [u8; 32],
    /// First Olm message (pre-key) from A to B.
    pub prekey_message: Vec<u8>,
    /// A's name.
    pub name: String,
}

/// The pair's permanent secrets. A (who showed the invitation) sends with
/// the a2b box and key, B with the b2a ones.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PairSecrets {
    /// Root of the pair.
    pub root: [u8; 32],
    /// Mailbox secret A → B.
    pub a2b_box: [u8; 32],
    /// Mailbox secret B → A.
    pub b2a_box: [u8; 32],
    /// Envelope key A → B.
    pub a2b_key: [u8; 32],
    /// Envelope key B → A.
    pub b2a_key: [u8; 32],
    /// Conversation id (32 hex characters).
    pub thread_id: String,
}

/// Keys and id from the invitation secret.
pub fn invite_keys(s: &[u8; 32]) -> InviteKeys {
    InviteKeys {
        invite_id: hex(&*hkdf::<16>(s, SALT, "invite-id")),
        request_box: *hkdf(s, SALT, "request-box"),
        request_key: *hkdf(s, SALT, "request-key"),
    }
}

/// Keys of the acceptance.
pub fn response_keys(s: &[u8; 32], k_b: &[u8; 32]) -> ResponseKeys {
    let ikm = Zeroizing::new([&s[..], k_b].concat());
    ResponseKeys {
        response_box: *hkdf(&ikm, SALT, "response-box"),
        response_key: *hkdf(&ikm, SALT, "response-key"),
    }
}

/// A fresh ephemeral X25519 key pair: (private, public).
pub fn ephemeral() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let private = Zeroizing::new(random_bytes::<32>());
    let public = public_of(&private);
    (private, public)
}

/// Public key of an X25519 private key.
pub fn public_of(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

/// `name` cut to [`MAX_NAME`] bytes without splitting a character.
pub fn truncate_name(name: &str) -> &str {
    let mut end = name.len().min(MAX_NAME);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N]> {
    if rest.len() < N {
        return Err(CoreError::Malformed);
    }
    let (head, tail) = rest.split_at(N);
    *rest = tail;
    Ok(head.try_into().expect("N bytes"))
}

fn version(pt: &[u8]) -> Result<&[u8]> {
    match pt.split_first() {
        Some((&VERSION, rest)) => Ok(rest),
        Some(_) => Err(CoreError::UnsupportedVersion),
        None => Err(CoreError::Malformed),
    }
}

/// B's request, under the given nonce (test vectors).
pub fn seal_request_with(
    s: &[u8; 32],
    req: &PairRequest,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let mut pt = Zeroizing::new(vec![VERSION]);
    for part in [
        &req.ephemeral_public,
        &req.k_b,
        &req.identity,
        &req.one_time_key,
    ] {
        pt.extend_from_slice(part);
    }
    pt.extend_from_slice(truncate_name(&req.name).as_bytes());
    Ok(seal_with(
        &invite_keys(s).request_key,
        nonce,
        &pad(&pt)?,
        AAD_REQUEST,
    ))
}

/// B's request, under a fresh random nonce.
pub fn seal_request(s: &[u8; 32], req: &PairRequest) -> Result<Vec<u8>> {
    seal_request_with(s, req, &random_bytes())
}

/// Open B's request.
pub fn open_request(s: &[u8; 32], blob: &[u8]) -> Result<PairRequest> {
    let pt = unpad(&open(&invite_keys(s).request_key, blob, AAD_REQUEST)?)?;
    let mut rest = version(&pt)?;
    Ok(PairRequest {
        ephemeral_public: take(&mut rest)?,
        k_b: take(&mut rest)?,
        identity: take(&mut rest)?,
        one_time_key: take(&mut rest)?,
        name: String::from_utf8_lossy(rest).into_owned(),
    })
}

/// A's acceptance, under the given nonce (test vectors).
pub fn seal_accept_with(
    s: &[u8; 32],
    k_b: &[u8; 32],
    acc: &PairAccept,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let len = u16::try_from(acc.prekey_message.len()).map_err(|_| CoreError::TooLarge)?;
    let mut pt = Zeroizing::new(vec![VERSION]);
    pt.extend_from_slice(&acc.ephemeral_public);
    pt.extend_from_slice(&acc.identity);
    pt.extend_from_slice(&len.to_be_bytes());
    pt.extend_from_slice(&acc.prekey_message);
    pt.extend_from_slice(truncate_name(&acc.name).as_bytes());
    Ok(seal_with(
        &response_keys(s, k_b).response_key,
        nonce,
        &pad(&pt)?,
        AAD_ACCEPT,
    ))
}

/// A's acceptance, under a fresh random nonce.
pub fn seal_accept(s: &[u8; 32], k_b: &[u8; 32], acc: &PairAccept) -> Result<Vec<u8>> {
    seal_accept_with(s, k_b, acc, &random_bytes())
}

/// Open A's acceptance.
pub fn open_accept(s: &[u8; 32], k_b: &[u8; 32], blob: &[u8]) -> Result<PairAccept> {
    let pt = unpad(&open(
        &response_keys(s, k_b).response_key,
        blob,
        AAD_ACCEPT,
    )?)?;
    let mut rest = version(&pt)?;
    let ephemeral_public = take(&mut rest)?;
    let identity = take(&mut rest)?;
    let len = usize::from(u16::from_be_bytes(take(&mut rest)?));
    if rest.len() < len {
        return Err(CoreError::Malformed);
    }
    let (msg, name) = rest.split_at(len);
    Ok(PairAccept {
        ephemeral_public,
        identity,
        prekey_message: msg.to_vec(),
        name: String::from_utf8_lossy(name).into_owned(),
    })
}

/// The 6-digit code both sides compare, as "ddd ddd".
pub fn sas(s: &[u8; 32], req: &PairRequest) -> String {
    let ikm = Zeroizing::new(
        [
            &s[..],
            &req.ephemeral_public,
            &req.k_b,
            &req.identity,
            &req.one_time_key,
        ]
        .concat(),
    );
    let h = hkdf::<8>(&ikm, SALT, "sas-v2");
    // As the app computed it: |i64| mod 10⁶ (i64::MIN, 1 chance in 2⁶⁴, aside).
    let n = i64::from_be_bytes(*h).unsigned_abs() % 1_000_000;
    format!("{:03} {:03}", n / 1000, n % 1000)
}

/// The pair's permanent secrets, on either side. `inviter`: true for A,
/// who showed the invitation. `Malformed` if the X25519 result is all
/// zeros (a low-order public key).
pub fn secrets(
    s: &[u8; 32],
    my_ephemeral_private: &[u8; 32],
    their_ephemeral_public: &[u8; 32],
    inviter: bool,
    identity_a: &[u8; 32],
    identity_b: &[u8; 32],
) -> Result<PairSecrets> {
    let mine = x25519_dalek::StaticSecret::from(*my_ephemeral_private);
    let my_public = x25519_dalek::PublicKey::from(&mine).to_bytes();
    let shared = mine.diffie_hellman(&x25519_dalek::PublicKey::from(*their_ephemeral_public));
    if !shared.was_contributory() {
        return Err(CoreError::Malformed);
    }
    let (e_a, e_b) = if inviter {
        (&my_public, their_ephemeral_public)
    } else {
        (their_ephemeral_public, &my_public)
    };
    let ikm = Zeroizing::new([&shared.as_bytes()[..], e_a, e_b, identity_a, identity_b].concat());
    let root = hkdf::<32>(&ikm, s, "root-v2");
    Ok(PairSecrets {
        root: *root,
        a2b_box: *hkdf(&*root, SALT, "a2b-box"),
        b2a_box: *hkdf(&*root, SALT, "b2a-box"),
        a2b_key: *hkdf(&*root, SALT, "a2b-key"),
        b2a_key: *hkdf(&*root, SALT, "b2a-key"),
        thread_id: hex(&*hkdf::<16>(&*root, SALT, "thread")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> PairRequest {
        PairRequest {
            ephemeral_public: [1; 32],
            k_b: [2; 32],
            identity: [3; 32],
            one_time_key: [4; 32],
            name: "Loutre".into(),
        }
    }

    #[test]
    fn names_are_cut_on_a_character_boundary() {
        let long = "é".repeat(40); // 80 bytes
        assert_eq!(truncate_name(&long).len(), 64);
        let odd = format!("a{}", "é".repeat(40)); // é straddles byte 64
        assert_eq!(truncate_name(&odd).len(), 63);
        assert_eq!(truncate_name("court"), "court");
    }

    #[test]
    fn request_and_accept_round_trip_and_bind_their_keys() {
        let s = [9; 32];
        let req = request();
        let blob = seal_request(&s, &req).unwrap();
        assert!(open_request(&s, &blob).unwrap() == req);
        assert_eq!(
            open_request(&[8; 32], &blob).err(),
            Some(CoreError::BadSignature)
        );
        let acc = PairAccept {
            ephemeral_public: [5; 32],
            identity: [6; 32],
            prekey_message: vec![7; 300],
            name: "Héron".into(),
        };
        let blob = seal_accept(&s, &req.k_b, &acc).unwrap();
        assert!(open_accept(&s, &req.k_b, &blob).unwrap() == acc);
        assert_eq!(
            open_accept(&s, &[0; 32], &blob).err(),
            Some(CoreError::BadSignature)
        );
        // A request is not an acceptance (other key, other AAD).
        let req_blob = seal_request(&s, &req).unwrap();
        assert!(open_accept(&s, &req.k_b, &req_blob).is_err());
    }

    #[test]
    fn both_sides_derive_the_same_secrets() {
        let s = [9; 32];
        let (a_priv, a_pub) = ephemeral();
        let (b_priv, b_pub) = ephemeral();
        let a = secrets(&s, &a_priv, &b_pub, true, &[1; 32], &[2; 32]).unwrap();
        let b = secrets(&s, &b_priv, &a_pub, false, &[1; 32], &[2; 32]).unwrap();
        assert_eq!(a.root, b.root);
        assert_eq!([a.a2b_box, a.b2a_box], [b.a2b_box, b.b2a_box]);
        assert_eq!([a.a2b_key, a.b2a_key], [b.a2b_key, b.b2a_key]);
        assert_eq!(a.thread_id, b.thread_id);
        assert_ne!(a.a2b_key, a.b2a_key);
        // Swapped roles give another root.
        let swapped = secrets(&s, &a_priv, &b_pub, false, &[1; 32], &[2; 32]).unwrap();
        assert_ne!(swapped.root, a.root);
    }

    #[test]
    fn a_low_order_public_key_is_refused() {
        let (a_priv, _) = ephemeral();
        assert_eq!(
            secrets(&[9; 32], &a_priv, &[0; 32], true, &[1; 32], &[2; 32]).err(),
            Some(CoreError::Malformed)
        );
    }

    #[test]
    fn a_future_version_is_reported() {
        let s = [9; 32];
        let mut pt = vec![3u8];
        pt.extend_from_slice(&[0; 128]);
        let blob = seal_with(
            &invite_keys(&s).request_key,
            &[0; 12],
            &pad(&pt).unwrap(),
            AAD_REQUEST,
        );
        assert_eq!(
            open_request(&s, &blob).err(),
            Some(CoreError::UnsupportedVersion)
        );
    }
}
