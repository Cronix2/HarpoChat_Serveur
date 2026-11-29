// SPDX-License-Identifier: Apache-2.0
//! Group encryption: Megolm, from vodozemac (the audited Rust
//! implementation, Apache-2.0).
//!
//! Each member owns one outbound [`GroupSession`] and sends its
//! `session_key` to the other members over their Olm sessions; each member
//! keeps one [`InboundGroupSession`] per other member. Pure state machines,
//! no I/O: the server only ever sees a Megolm message as the inside of a
//! mailbox blob. States are stored as *pickles*, encrypted here with a
//! 32-byte key the app holds.
//!
//! Megolm v1 (libolm-compatible: AES-256-CBC, HMAC-SHA-256 truncated to 8
//! bytes, Ed25519 signature of the sending session). A message is at most
//! [`megolm_max_message_len`] bytes.
//!
//! Megolm does **not** refuse a replayed message: decrypting the same
//! message twice gives the same plaintext and the same `message_index`. The
//! app rejects a `(session_id, message_index)` it has already seen.

use std::sync::{Arc, Mutex, MutexGuard};

use vodozemac::megolm::{
    DecryptionError, GroupSession as VGroupSession, GroupSessionPickle,
    InboundGroupSession as VInboundGroupSession, InboundGroupSessionPickle, MegolmMessage,
    SessionConfig, SessionKey,
};

use crate::{fixed, FfiError, FfiResult};

fn lock<T>(m: &Mutex<T>) -> FfiResult<MutexGuard<'_, T>> {
    m.lock().map_err(|_| FfiError::InvalidArgument)
}

fn pickle_text(pickle: &[u8]) -> FfiResult<&str> {
    std::str::from_utf8(pickle).map_err(|_| FfiError::Malformed)
}

/// Bytes a protobuf varint of `v` takes.
fn varint_len(mut v: u64) -> u64 {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

/// Largest Megolm message (v1) for a plaintext of `plaintext_len` bytes:
/// version (1) + message index (≤ 6) + ciphertext (AES-CBC, padded to the
/// next 16 bytes, with its 1-byte tag and length) + MAC (8) + signature (64).
#[uniffi::export]
pub fn megolm_max_message_len(plaintext_len: u32) -> u32 {
    let ct = (u64::from(plaintext_len) / 16 + 1) * 16;
    let len = 1 + (1 + varint_len(u64::from(u32::MAX))) + (1 + varint_len(ct) + ct) + 8 + 64;
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// The sending side of a member: encrypts its messages to the group.
#[derive(uniffi::Object)]
pub struct GroupSession(Mutex<VGroupSession>);

impl std::fmt::Debug for GroupSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GroupSession")
    }
}

#[uniffi::export]
impl GroupSession {
    /// A fresh session (new ratchet, new signing key, index 0).
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(VGroupSession::new(
            SessionConfig::version_1(),
        ))))
    }

    /// Restore a session from [`GroupSession::pickle`] with the same key.
    #[uniffi::constructor]
    pub fn from_pickle(pickle: Vec<u8>, key: Vec<u8>) -> FfiResult<Arc<Self>> {
        let p = GroupSessionPickle::from_encrypted(pickle_text(&pickle)?, &fixed::<32>(&key)?)
            .map_err(|_| FfiError::BadSignature)?;
        Ok(Arc::new(Self(Mutex::new(VGroupSession::from_pickle(p)))))
    }

    /// Encrypted state, to store after every `encrypt`. `key`: 32 bytes.
    pub fn pickle(&self, key: Vec<u8>) -> FfiResult<Vec<u8>> {
        let key = fixed::<32>(&key)?;
        Ok(lock(&self.0)?.pickle().encrypt(&key).into_bytes())
    }

    /// Session identifier (unpadded base64 of its Ed25519 public key), the
    /// same on every member's inbound copy.
    pub fn session_id(&self) -> FfiResult<String> {
        Ok(lock(&self.0)?.session_id())
    }

    /// Index the next message will carry.
    pub fn message_index(&self) -> FfiResult<u32> {
        Ok(lock(&self.0)?.message_index())
    }

    /// Session key to send to the other members (over Olm): it lets them
    /// decrypt this session's messages from the current index on. Signed
    /// by the session.
    pub fn session_key(&self) -> FfiResult<Vec<u8>> {
        Ok(lock(&self.0)?.session_key().to_bytes())
    }

    /// Encrypt a message for the group (the index then advances).
    pub fn encrypt(&self, plaintext: Vec<u8>) -> FfiResult<Vec<u8>> {
        Ok(lock(&self.0)?.encrypt(&plaintext).to_bytes())
    }
}

/// A decrypted group message.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupDecrypted {
    /// Plaintext.
    pub plaintext: Vec<u8>,
    /// Index of the message in its session (reject one already seen).
    pub message_index: u32,
}

/// The receiving side, for one other member's [`GroupSession`].
#[derive(uniffi::Object)]
pub struct InboundGroupSession(Mutex<VInboundGroupSession>);

impl std::fmt::Debug for InboundGroupSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InboundGroupSession")
    }
}

#[uniffi::export]
impl InboundGroupSession {
    /// From a member's [`GroupSession::session_key`], received over an
    /// authenticated channel (Olm). Its signature is checked.
    #[uniffi::constructor]
    pub fn new(session_key: Vec<u8>) -> FfiResult<Arc<Self>> {
        let key = SessionKey::from_bytes(&session_key).map_err(|e| match e {
            vodozemac::megolm::SessionKeyDecodeError::Signature(_) => FfiError::BadSignature,
            _ => FfiError::Malformed,
        })?;
        Ok(Arc::new(Self(Mutex::new(VInboundGroupSession::new(
            &key,
            SessionConfig::version_1(),
        )))))
    }

    /// Restore a session from [`InboundGroupSession::pickle`].
    #[uniffi::constructor]
    pub fn from_pickle(pickle: Vec<u8>, key: Vec<u8>) -> FfiResult<Arc<Self>> {
        let p =
            InboundGroupSessionPickle::from_encrypted(pickle_text(&pickle)?, &fixed::<32>(&key)?)
                .map_err(|_| FfiError::BadSignature)?;
        Ok(Arc::new(Self(Mutex::new(
            VInboundGroupSession::from_pickle(p),
        ))))
    }

    /// Encrypted state, to store. `key`: 32 bytes.
    pub fn pickle(&self, key: Vec<u8>) -> FfiResult<Vec<u8>> {
        let key = fixed::<32>(&key)?;
        Ok(lock(&self.0)?.pickle().encrypt(&key).into_bytes())
    }

    /// Identifier of the sending session.
    pub fn session_id(&self) -> FfiResult<String> {
        Ok(lock(&self.0)?.session_id())
    }

    /// Lowest message index this copy can decrypt.
    pub fn first_known_index(&self) -> FfiResult<u32> {
        Ok(lock(&self.0)?.first_known_index())
    }

    /// Decrypt a message of the sending session. `BadSignature`: forged or
    /// altered (or another session's); `Expired`: index below
    /// [`InboundGroupSession::first_known_index`]; `Malformed`: not a
    /// Megolm message.
    pub fn decrypt(&self, message: Vec<u8>) -> FfiResult<GroupDecrypted> {
        let msg = MegolmMessage::from_bytes(&message).map_err(|_| FfiError::Malformed)?;
        let d = lock(&self.0)?.decrypt(&msg).map_err(|e| match e {
            DecryptionError::UnknownMessageIndex(..) => FfiError::Expired,
            _ => FfiError::BadSignature,
        })?;
        Ok(GroupDecrypted {
            plaintext: d.plaintext,
            message_index: d.message_index,
        })
    }
}
