// SPDX-License-Identifier: Apache-2.0
//! Megolm (vodozemac) through the exported API, as the app uses it.

use corekit::*;

const KEY: [u8; 32] = [7; 32];
/// Largest blob the app uses (four sizes, 1 400 bytes max).
const BLOB_MAX: usize = 1400;

#[test]
fn three_members_read_each_other() {
    let senders: Vec<_> = (0..3).map(|_| GroupSession::new()).collect();
    // Every member builds an inbound copy of every other member's session.
    let inbound: Vec<Vec<_>> = (0..3)
        .map(|me| {
            (0..3)
                .filter(|&o| o != me)
                .map(|o| InboundGroupSession::new(senders[o].session_key().unwrap()).unwrap())
                .collect()
        })
        .collect();
    for (o, s) in senders.iter().enumerate() {
        let text = format!("de {o}").into_bytes();
        assert_eq!(s.message_index().unwrap(), 0);
        let m = s.encrypt(text.clone()).unwrap();
        assert_eq!(s.message_index().unwrap(), 1);
        for (me, copies) in inbound.iter().enumerate() {
            if me == o {
                continue;
            }
            let copy = copies
                .iter()
                .find(|c| c.session_id().unwrap() == s.session_id().unwrap())
                .unwrap();
            let d = copy.decrypt(m.clone()).unwrap();
            assert_eq!(d.plaintext, text);
            assert_eq!(d.message_index, 0);
        }
    }
}

#[test]
fn size_bound_holds_and_a_1100_byte_text_fits() {
    let s = GroupSession::new();
    for n in [0usize, 1, 15, 16, 17, 500, 1100, 1159, 1300] {
        let m = s.encrypt(vec![b'x'; n]).unwrap();
        let bound = megolm_max_message_len(n as u32) as usize;
        assert!(m.len() <= bound, "{n}: {} > {bound}", m.len());
        // Only the index varint can be shorter than the bound assumes.
        assert!(bound - m.len() <= 6, "{n}: {} vs {bound}", m.len());
    }
    assert!(megolm_max_message_len(1100) as usize <= BLOB_MAX);
    println!("1100 B -> at most {} B", megolm_max_message_len(1100));
}

#[test]
fn replay_decrypts_again_forgery_and_foreign_session_refused() {
    let alice = GroupSession::new();
    let bob_copy = InboundGroupSession::new(alice.session_key().unwrap()).unwrap();
    let m0 = alice.encrypt(b"0".to_vec()).unwrap();
    let m1 = alice.encrypt(b"1".to_vec()).unwrap();
    // Out of order is fine.
    assert_eq!(bob_copy.decrypt(m1.clone()).unwrap().message_index, 1);
    assert_eq!(bob_copy.decrypt(m0.clone()).unwrap().message_index, 0);
    // A replay decrypts again, same index: the app must reject it.
    assert_eq!(bob_copy.decrypt(m0.clone()).unwrap().message_index, 0);
    // Altered byte: refused.
    let mut forged = m1.clone();
    let mid = forged.len() / 2;
    forged[mid] ^= 1;
    assert_eq!(bob_copy.decrypt(forged).err(), Some(FfiError::BadSignature));
    // A message of another session: refused.
    let mallory = GroupSession::new();
    let other = mallory.encrypt(b"x".to_vec()).unwrap();
    assert_eq!(bob_copy.decrypt(other).err(), Some(FfiError::BadSignature));
    assert_eq!(
        bob_copy.decrypt(b"garbage".to_vec()).err(),
        Some(FfiError::Malformed)
    );
}

#[test]
fn a_key_shared_late_cannot_read_earlier_messages() {
    let alice = GroupSession::new();
    let early = alice.encrypt(b"avant".to_vec()).unwrap();
    let late = InboundGroupSession::new(alice.session_key().unwrap()).unwrap();
    assert_eq!(late.first_known_index().unwrap(), 1);
    assert_eq!(late.decrypt(early).err(), Some(FfiError::Expired));
    let next = alice.encrypt(b"apres".to_vec()).unwrap();
    assert_eq!(late.decrypt(next).unwrap().plaintext, b"apres");
}

#[test]
fn session_keys_are_checked() {
    let mut key = GroupSession::new().session_key().unwrap();
    let last = key.len() - 1;
    key[last] ^= 1; // inside the signature
    assert_eq!(
        InboundGroupSession::new(key).err(),
        Some(FfiError::BadSignature)
    );
    assert_eq!(
        InboundGroupSession::new(vec![1; 10]).err(),
        Some(FfiError::Malformed)
    );
}

#[test]
fn pickles_round_trip_and_need_the_key() {
    let alice = GroupSession::new();
    let bob_copy = InboundGroupSession::new(alice.session_key().unwrap()).unwrap();
    alice.encrypt(b"0".to_vec()).unwrap();

    let a2 = GroupSession::from_pickle(alice.pickle(KEY.to_vec()).unwrap(), KEY.to_vec()).unwrap();
    assert_eq!(a2.session_id().unwrap(), alice.session_id().unwrap());
    assert_eq!(a2.message_index().unwrap(), 1);
    let p = bob_copy.pickle(KEY.to_vec()).unwrap();
    assert_eq!(
        InboundGroupSession::from_pickle(p.clone(), vec![8; 32]).err(),
        Some(FfiError::BadSignature)
    );
    assert_eq!(
        InboundGroupSession::from_pickle(p.clone(), vec![7; 31]).err(),
        Some(FfiError::InvalidArgument)
    );
    let b2 = InboundGroupSession::from_pickle(p, KEY.to_vec()).unwrap();
    let m = a2.encrypt(b"apres".to_vec()).unwrap();
    let d = b2.decrypt(m).unwrap();
    assert_eq!((d.plaintext, d.message_index), (b"apres".to_vec(), 1));
    assert!(GroupSession::from_pickle(b"garbage".to_vec(), KEY.to_vec()).is_err());
}
