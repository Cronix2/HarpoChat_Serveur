// SPDX-License-Identifier: Apache-2.0
//! The app's end-to-end formats (see `harpochat_core::app`): pairing,
//! contact envelopes, group envelopes. Byte for byte those of the Kotlin
//! code they replace (v0.6.0).
//!
//! Functions that draw a nonce take `test_nonce`: always `null` in the app,
//! a fixed 12-byte value only to replay test vectors. Never reuse a nonce
//! under one key.

use harpochat_core::app::{self, group, pairing};
use harpochat_core::keys::random_bytes;
use zeroize::Zeroizing;

use crate::{fixed, FfiError, FfiResult};

fn nonce(test_nonce: Option<Vec<u8>>) -> FfiResult<[u8; app::NONCE_LEN]> {
    test_nonce.map_or_else(|| Ok(random_bytes()), |n| fixed(&n))
}

fn key32(v: &[u8]) -> FfiResult<Zeroizing<[u8; 32]>> {
    fixed::<32>(v).map(Zeroizing::new)
}

// ---------------------------------------------------------------------------
// Hashes and padding
// ---------------------------------------------------------------------------

/// SHA-256 of `data`.
#[uniffi::export]
pub fn sha256(data: Vec<u8>) -> Vec<u8> {
    app::sha256(&data).to_vec()
}

/// HMAC-SHA256 of `data` under `key` (any length).
#[uniffi::export]
pub fn hmac_sha256(key: Vec<u8>, data: Vec<u8>) -> Vec<u8> {
    app::hmac_sha256(&key, &data).to_vec()
}

/// `len (u16 BE) ‖ data ‖ zeros` up to the smallest blob bucket − 28
/// (228, 484, 996 or 1372 bytes). `TooLarge` above 1370 bytes.
#[uniffi::export]
pub fn pad_message(data: Vec<u8>) -> FfiResult<Vec<u8>> {
    Ok(app::pad(&data)?.to_vec())
}

/// The data inside a [`pad_message`] output. `Malformed` if the announced
/// length exceeds what follows.
#[uniffi::export]
pub fn unpad_message(padded: Vec<u8>) -> FfiResult<Vec<u8>> {
    Ok(app::unpad(&padded)?.to_vec())
}

// ---------------------------------------------------------------------------
// Pairing (spec §9)
// ---------------------------------------------------------------------------

/// An X25519 key pair.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct X25519KeyPair {
    /// Private key (32 bytes): keep it until the pairing ends, then erase it.
    pub private_key: Vec<u8>,
    /// Public key (32 bytes).
    pub public_key: Vec<u8>,
}

/// A fresh ephemeral X25519 key pair for a pairing.
#[uniffi::export]
pub fn x25519_keypair() -> X25519KeyPair {
    let (private, public) = pairing::ephemeral();
    X25519KeyPair {
        private_key: private.to_vec(),
        public_key: public.to_vec(),
    }
}

/// What the invitation secret gives at once.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingInviteKeys {
    /// Public name of the invitation (32 hex characters).
    pub invite_id: String,
    /// Mailbox secret where B drops its request.
    pub request_box: Vec<u8>,
    /// Key of the request.
    pub request_key: Vec<u8>,
}

/// Keys of the acceptance.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingResponseKeys {
    /// Mailbox secret where A drops its acceptance.
    pub response_box: Vec<u8>,
    /// Key of the acceptance.
    pub response_key: Vec<u8>,
}

/// B's request.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingRequest {
    /// B's ephemeral X25519 public key (32 bytes).
    pub ephemeral_public: Vec<u8>,
    /// B's random `kB` (32 bytes).
    pub k_b: Vec<u8>,
    /// B's Olm identity key (32 bytes).
    pub identity: Vec<u8>,
    /// B's Olm one-time key (32 bytes).
    pub one_time_key: Vec<u8>,
    /// B's name: cut to 64 UTF-8 bytes when sealed.
    pub name: String,
}

/// A's acceptance.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingAccept {
    /// A's ephemeral X25519 public key (32 bytes).
    pub ephemeral_public: Vec<u8>,
    /// A's Olm identity key (32 bytes).
    pub identity: Vec<u8>,
    /// First Olm message (pre-key) from A to B.
    pub prekey_message: Vec<u8>,
    /// A's name: cut to 64 UTF-8 bytes when sealed.
    pub name: String,
}

/// The pair's permanent secrets. A (who showed the invitation) sends with
/// the a2b box and key, B with the b2a ones.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingSecrets {
    /// Root of the pair.
    pub root: Vec<u8>,
    /// Mailbox secret A → B.
    pub a2b_box: Vec<u8>,
    /// Mailbox secret B → A.
    pub b2a_box: Vec<u8>,
    /// Envelope key A → B.
    pub a2b_key: Vec<u8>,
    /// Envelope key B → A.
    pub b2a_key: Vec<u8>,
    /// Conversation id (32 hex characters).
    pub thread_id: String,
}

impl TryFrom<&PairingRequest> for pairing::PairRequest {
    type Error = FfiError;
    fn try_from(r: &PairingRequest) -> FfiResult<Self> {
        Ok(Self {
            ephemeral_public: fixed(&r.ephemeral_public)?,
            k_b: fixed(&r.k_b)?,
            identity: fixed(&r.identity)?,
            one_time_key: fixed(&r.one_time_key)?,
            name: r.name.clone(),
        })
    }
}

impl From<&pairing::PairRequest> for PairingRequest {
    fn from(r: &pairing::PairRequest) -> Self {
        Self {
            ephemeral_public: r.ephemeral_public.to_vec(),
            k_b: r.k_b.to_vec(),
            identity: r.identity.to_vec(),
            one_time_key: r.one_time_key.to_vec(),
            name: r.name.clone(),
        }
    }
}

/// Keys and id from the invitation secret `s` (32 bytes).
#[uniffi::export]
pub fn pairing_invite_keys(s: Vec<u8>) -> FfiResult<PairingInviteKeys> {
    let k = pairing::invite_keys(&*key32(&s)?);
    Ok(PairingInviteKeys {
        invite_id: k.invite_id.clone(),
        request_box: k.request_box.to_vec(),
        request_key: k.request_key.to_vec(),
    })
}

/// Keys of the acceptance, from `s` and B's `kB`.
#[uniffi::export]
pub fn pairing_response_keys(s: Vec<u8>, k_b: Vec<u8>) -> FfiResult<PairingResponseKeys> {
    let k = pairing::response_keys(&*key32(&s)?, &*key32(&k_b)?);
    Ok(PairingResponseKeys {
        response_box: k.response_box.to_vec(),
        response_key: k.response_key.to_vec(),
    })
}

/// Seal B's request (a blob of 256 or 512 bytes).
#[uniffi::export]
pub fn pairing_request_seal(
    s: Vec<u8>,
    request: PairingRequest,
    test_nonce: Option<Vec<u8>>,
) -> FfiResult<Vec<u8>> {
    let req = pairing::PairRequest::try_from(&request)?;
    Ok(pairing::seal_request_with(
        &*key32(&s)?,
        &req,
        &nonce(test_nonce)?,
    )?)
}

/// Open B's request.
#[uniffi::export]
pub fn pairing_request_open(s: Vec<u8>, blob: Vec<u8>) -> FfiResult<PairingRequest> {
    Ok((&pairing::open_request(&*key32(&s)?, &blob)?).into())
}

/// Seal A's acceptance.
#[uniffi::export]
pub fn pairing_accept_seal(
    s: Vec<u8>,
    k_b: Vec<u8>,
    accept: PairingAccept,
    test_nonce: Option<Vec<u8>>,
) -> FfiResult<Vec<u8>> {
    let acc = pairing::PairAccept {
        ephemeral_public: fixed(&accept.ephemeral_public)?,
        identity: fixed(&accept.identity)?,
        prekey_message: accept.prekey_message,
        name: accept.name,
    };
    Ok(pairing::seal_accept_with(
        &*key32(&s)?,
        &*key32(&k_b)?,
        &acc,
        &nonce(test_nonce)?,
    )?)
}

/// Open A's acceptance.
#[uniffi::export]
pub fn pairing_accept_open(s: Vec<u8>, k_b: Vec<u8>, blob: Vec<u8>) -> FfiResult<PairingAccept> {
    let acc = pairing::open_accept(&*key32(&s)?, &*key32(&k_b)?, &blob)?;
    Ok(PairingAccept {
        ephemeral_public: acc.ephemeral_public.to_vec(),
        identity: acc.identity.to_vec(),
        prekey_message: acc.prekey_message.clone(),
        name: acc.name.clone(),
    })
}

/// The 6-digit code both sides compare, as "ddd ddd".
#[uniffi::export]
pub fn pairing_sas(s: Vec<u8>, request: PairingRequest) -> FfiResult<String> {
    let req = pairing::PairRequest::try_from(&request)?;
    Ok(pairing::sas(&*key32(&s)?, &req))
}

/// The pair's permanent secrets, on either side. `inviter`: true for A,
/// who showed the invitation. `Malformed` if the other ephemeral key is
/// of low order (all-zero X25519 result).
#[uniffi::export]
pub fn pairing_secrets(
    s: Vec<u8>,
    my_ephemeral_private: Vec<u8>,
    their_ephemeral_public: Vec<u8>,
    inviter: bool,
    identity_a: Vec<u8>,
    identity_b: Vec<u8>,
) -> FfiResult<PairingSecrets> {
    let p = pairing::secrets(
        &*key32(&s)?,
        &*key32(&my_ephemeral_private)?,
        &fixed(&their_ephemeral_public)?,
        inviter,
        &fixed(&identity_a)?,
        &fixed(&identity_b)?,
    )?;
    Ok(PairingSecrets {
        root: p.root.to_vec(),
        a2b_box: p.a2b_box.to_vec(),
        b2a_box: p.b2a_box.to_vec(),
        a2b_key: p.a2b_key.to_vec(),
        b2a_key: p.b2a_key.to_vec(),
        thread_id: p.thread_id.clone(),
    })
}

// ---------------------------------------------------------------------------
// Contact envelopes
// ---------------------------------------------------------------------------

/// An opened contact envelope.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ContactOpened {
    /// Olm message type.
    pub olm_type: u8,
    /// Olm message body.
    pub body: Vec<u8>,
}

/// Seal an Olm message for a contact under the direction key (a2b or b2a
/// of [`PairingSecrets`]). `TooLarge` above 1369 bytes of body.
#[uniffi::export]
pub fn contact_envelope_seal(
    key: Vec<u8>,
    olm_type: u8,
    body: Vec<u8>,
    test_nonce: Option<Vec<u8>>,
) -> FfiResult<Vec<u8>> {
    Ok(app::contact_seal_with(
        &*key32(&key)?,
        olm_type,
        &body,
        &nonce(test_nonce)?,
    )?)
}

/// Open a contact envelope. `BadSignature`: not sealed under `key`, or
/// altered; `Malformed`: fewer than 2 bytes inside.
#[uniffi::export]
pub fn contact_envelope_open(key: Vec<u8>, blob: Vec<u8>) -> FfiResult<ContactOpened> {
    let (olm_type, body) = app::contact_open(&*key32(&key)?, &blob)?;
    Ok(ContactOpened { olm_type, body })
}

// ---------------------------------------------------------------------------
// Group envelopes
// ---------------------------------------------------------------------------

/// Keys of a group.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupEnvelopeKeys {
    /// Mailbox secret of the group.
    pub group_box: Vec<u8>,
    /// Envelope key.
    pub envelope_key: Vec<u8>,
}

/// An opened group envelope.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupOpened {
    /// Kind (1 to 255, numbered by the app).
    pub kind: u8,
    /// Content.
    pub content: Vec<u8>,
}

/// A verified SESSION content.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupSessionKey {
    /// Rank of the sender.
    pub rank: u8,
    /// Its Megolm session key.
    pub megolm_key: Vec<u8>,
}

/// A verified RECOG content.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupRecog {
    /// Rank of the sender.
    pub rank: u8,
    /// The 64 codes, real and random alike (8 bytes each).
    pub codes: Vec<Vec<u8>>,
}

/// A verified TRANSFER content.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupTransfer {
    /// Rank handing its role over (the signer).
    pub from: u8,
    /// Rank receiving it.
    pub to: u8,
}

/// Keys of a group from its secret (32 bytes) and id (16 bytes).
#[uniffi::export]
pub fn group_keys(secret: Vec<u8>, gid: Vec<u8>) -> FfiResult<GroupEnvelopeKeys> {
    let k = group::keys(&*key32(&secret)?, &fixed(&gid)?);
    Ok(GroupEnvelopeKeys {
        group_box: k.group_box.to_vec(),
        envelope_key: k.envelope_key.to_vec(),
    })
}

/// Subscriber token (16 bytes) of a member, from its signing seed.
#[uniffi::export]
pub fn group_subscriber_token(seed: Vec<u8>, group_box: Vec<u8>) -> FfiResult<Vec<u8>> {
    Ok(group::subscriber_token(&seed, &*key32(&group_box)?).to_vec())
}

/// Seal a group blob. `Malformed` if `kind` is 0; `TooLarge` above 1369
/// bytes of content.
#[uniffi::export]
pub fn group_envelope_seal(
    envelope_key: Vec<u8>,
    kind: u8,
    content: Vec<u8>,
    test_nonce: Option<Vec<u8>>,
) -> FfiResult<Vec<u8>> {
    Ok(group::seal_with(
        &*key32(&envelope_key)?,
        kind,
        &content,
        &nonce(test_nonce)?,
    )?)
}

/// Open a group blob. `BadSignature`: not sealed under this key, or
/// altered; `Malformed`: empty inside.
#[uniffi::export]
pub fn group_envelope_open(envelope_key: Vec<u8>, blob: Vec<u8>) -> FfiResult<GroupOpened> {
    let (kind, content) = group::open(&*key32(&envelope_key)?, &blob)?;
    Ok(GroupOpened { kind, content })
}

/// Ed25519 public key of a member's signing seed (32 bytes).
#[uniffi::export]
pub fn group_signing_public(seed: Vec<u8>) -> FfiResult<Vec<u8>> {
    Ok(group::signing_public(&*key32(&seed)?).to_vec())
}

/// Rank of the sender of a group content (its first byte), to look up
/// the signing key before verifying.
#[uniffi::export]
pub fn group_content_rank(content: Vec<u8>) -> FfiResult<u8> {
    content.first().copied().ok_or(FfiError::Malformed)
}

/// SESSION content: this member's Megolm session key, signed.
#[uniffi::export]
pub fn group_session_content(
    seed: Vec<u8>,
    gid: Vec<u8>,
    generation: u32,
    rank: u8,
    megolm_key: Vec<u8>,
) -> FfiResult<Vec<u8>> {
    Ok(group::session_content(
        &*key32(&seed)?,
        &fixed(&gid)?,
        generation,
        rank,
        &megolm_key,
    )?)
}

/// Verify a SESSION content against the signing key of its rank.
#[uniffi::export]
pub fn group_session_verify(
    content: Vec<u8>,
    gid: Vec<u8>,
    generation: u32,
    signer: Vec<u8>,
) -> FfiResult<GroupSessionKey> {
    let (rank, megolm_key) =
        group::session_verify(&content, &fixed(&gid)?, generation, &fixed(&signer)?)?;
    Ok(GroupSessionKey { rank, megolm_key })
}

/// RECOG code (8 bytes) of a contact for this group, from a direction key
/// of the pair (the same one the app used before v0.6.0).
#[uniffi::export]
pub fn group_recog_code(direction_key: Vec<u8>, gid: Vec<u8>) -> FfiResult<Vec<u8>> {
    Ok(group::recog_code(&*key32(&direction_key)?, &fixed(&gid)?).to_vec())
}

/// RECOG content: up to 64 codes (8 bytes each), filled up with random
/// ones and shuffled, signed. `TooLarge` above 64.
#[uniffi::export]
pub fn group_recog_content(
    seed: Vec<u8>,
    gid: Vec<u8>,
    generation: u32,
    rank: u8,
    codes: Vec<Vec<u8>>,
) -> FfiResult<Vec<u8>> {
    let codes = codes
        .iter()
        .map(|c| fixed::<{ group::RECOG_CODE_LEN }>(c))
        .collect::<FfiResult<Vec<_>>>()?;
    Ok(group::recog_content(
        &*key32(&seed)?,
        &fixed(&gid)?,
        generation,
        rank,
        &codes,
    )?)
}

/// Verify a RECOG content against the signing key of its rank.
#[uniffi::export]
pub fn group_recog_verify(
    content: Vec<u8>,
    gid: Vec<u8>,
    generation: u32,
    signer: Vec<u8>,
) -> FfiResult<GroupRecog> {
    let (rank, codes) = group::recog_verify(&content, &fixed(&gid)?, generation, &fixed(&signer)?)?;
    Ok(GroupRecog {
        rank,
        codes: codes.iter().map(|c| c.to_vec()).collect(),
    })
}

/// LEAVE content: this member leaves the group.
#[uniffi::export]
pub fn group_leave_content(
    seed: Vec<u8>,
    gid: Vec<u8>,
    generation: u32,
    rank: u8,
) -> FfiResult<Vec<u8>> {
    Ok(group::leave_content(
        &*key32(&seed)?,
        &fixed(&gid)?,
        generation,
        rank,
    ))
}

/// Verify a LEAVE content: the rank leaving.
#[uniffi::export]
pub fn group_leave_verify(
    content: Vec<u8>,
    gid: Vec<u8>,
    generation: u32,
    signer: Vec<u8>,
) -> FfiResult<u8> {
    Ok(group::leave_verify(
        &content,
        &fixed(&gid)?,
        generation,
        &fixed(&signer)?,
    )?)
}

/// TRANSFER content: rank `from` (this member) hands its role to `to`.
#[uniffi::export]
pub fn group_transfer_content(
    seed: Vec<u8>,
    gid: Vec<u8>,
    generation: u32,
    from: u8,
    to: u8,
) -> FfiResult<Vec<u8>> {
    Ok(group::transfer_content(
        &*key32(&seed)?,
        &fixed(&gid)?,
        generation,
        from,
        to,
    ))
}

/// Verify a TRANSFER content against the signing key of rank `from`.
#[uniffi::export]
pub fn group_transfer_verify(
    content: Vec<u8>,
    gid: Vec<u8>,
    generation: u32,
    signer: Vec<u8>,
) -> FfiResult<GroupTransfer> {
    let (from, to) = group::transfer_verify(&content, &fixed(&gid)?, generation, &fixed(&signer)?)?;
    Ok(GroupTransfer { from, to })
}
