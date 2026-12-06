// SPDX-License-Identifier: Apache-2.0
//! The app's formats through the exported functions, against the Kotlin
//! vectors (shared with harpochat-core's tests).

use corekit::appcrypto::*;
use corekit::FfiError;
use serde_json::Value;

struct V(Value);

impl V {
    fn load() -> Self {
        Self(
            serde_json::from_str(include_str!(
                "../../harpochat-core/tests/data/app-crypto-vectors.json"
            ))
            .unwrap(),
        )
    }
    fn s(&self, k: &str) -> String {
        self.0[k].as_str().unwrap().to_owned()
    }
    fn b(&self, k: &str) -> Vec<u8> {
        hex::decode(self.s(k)).unwrap()
    }
}

#[test]
fn pairing_through_the_bindings() {
    let v = V::load();
    let s = v.b("in_secret_s");
    let inv = pairing_invite_keys(s.clone()).unwrap();
    assert_eq!(inv.invite_id, v.s("pair_invite_id"));
    assert_eq!(inv.request_box, v.b("pair_request_box"));
    let resp = pairing_response_keys(s.clone(), v.b("in_kB")).unwrap();
    assert_eq!(resp.response_key, v.b("pair_response_key"));

    let req = PairingRequest {
        ephemeral_public: v.b("in_b_ephemeral_public"),
        k_b: v.b("in_kB"),
        identity: v.b("in_b_identity"),
        one_time_key: v.b("in_b_one_time_key"),
        name: v.s("in_name_b"),
    };
    let blob = pairing_request_seal(s.clone(), req.clone(), Some(v.b("in_nonce"))).unwrap();
    assert_eq!(blob, v.b("pair_request_blob"));
    assert_eq!(pairing_request_open(s.clone(), blob).unwrap(), req);
    assert_eq!(
        pairing_sas(s.clone(), req.clone()).unwrap(),
        v.s("pair_sas")
    );

    let acc = PairingAccept {
        ephemeral_public: v.b("in_a_ephemeral_public"),
        identity: v.b("in_a_identity"),
        prekey_message: v.b("in_olm_hello"),
        name: v.s("in_name_a"),
    };
    let blob = pairing_accept_seal(
        s.clone(),
        req.k_b.clone(),
        acc.clone(),
        Some(v.b("in_nonce")),
    )
    .unwrap();
    assert_eq!(blob, v.b("pair_accept_blob"));
    assert_eq!(
        pairing_accept_open(s.clone(), req.k_b.clone(), blob).unwrap(),
        acc
    );

    let a = pairing_secrets(
        s.clone(),
        v.b("in_a_ephemeral_private"),
        v.b("in_b_ephemeral_public"),
        true,
        v.b("in_a_identity"),
        v.b("in_b_identity"),
    )
    .unwrap();
    assert_eq!(a.root, v.b("pair_root"));
    assert_eq!(a.a2b_key, v.b("pair_a2b_key"));
    assert_eq!(a.thread_id, v.s("pair_thread_id"));

    // Random nonce by default: two seals differ, both open.
    let r1 = pairing_request_seal(s.clone(), req.clone(), None).unwrap();
    let r2 = pairing_request_seal(s.clone(), req.clone(), None).unwrap();
    assert_ne!(r1, r2);
    assert_eq!(pairing_request_open(s.clone(), r2).unwrap(), req);

    // Wrong lengths.
    assert_eq!(
        pairing_request_seal(s.clone(), req.clone(), Some(vec![0; 11])).err(),
        Some(FfiError::InvalidArgument)
    );
    assert_eq!(
        pairing_invite_keys(vec![0; 31]).err(),
        Some(FfiError::InvalidArgument)
    );
    let kp = x25519_keypair();
    assert_eq!((kp.private_key.len(), kp.public_key.len()), (32, 32));
}

#[test]
fn envelopes_through_the_bindings() {
    let v = V::load();
    let nonce = Some(v.b("in_nonce"));
    let key = v.b("pair_a2b_key");
    let body = v.b("contact_olm_body");
    let blob = contact_envelope_seal(key.clone(), 1, body.clone(), nonce.clone()).unwrap();
    assert_eq!(blob, v.b("contact_envelope_blob"));
    assert_eq!(
        contact_envelope_open(key, blob).unwrap(),
        ContactOpened { olm_type: 1, body }
    );

    let gid = v.b("group_id");
    let k = group_keys(v.b("group_secret"), gid.clone()).unwrap();
    assert_eq!(k.group_box, v.b("group_box"));
    let content = v.b("group_content");
    let blob = group_envelope_seal(k.envelope_key.clone(), 2, content.clone(), nonce).unwrap();
    assert_eq!(blob, v.b("group_blob"));
    assert_eq!(
        group_envelope_open(k.envelope_key.clone(), blob).unwrap(),
        GroupOpened { kind: 2, content }
    );

    let seed = v.b("group_signing_seed");
    let public = group_signing_public(seed.clone()).unwrap();
    assert_eq!(public, v.b("group_signing_public"));
    assert_eq!(
        group_subscriber_token(seed.clone(), k.group_box).unwrap(),
        v.b("group_subscriber_token")
    );
    let session =
        group_session_content(seed.clone(), gid.clone(), 7, 3, v.b("group_session_key")).unwrap();
    assert_eq!(session, v.b("group_session_content_gen7_rank3"));
    assert_eq!(group_content_rank(session.clone()), Ok(3));
    assert_eq!(
        group_session_verify(session, gid.clone(), 7, public.clone())
            .unwrap()
            .megolm_key,
        v.b("group_session_key")
    );
    let code = group_recog_code(v.b("pair_a2b_key"), gid.clone()).unwrap();
    assert_eq!(code, v.b("group_recog_tag"));
    let recog = group_recog_content(seed.clone(), gid.clone(), 7, 3, vec![code.clone()]).unwrap();
    let back = group_recog_verify(recog, gid.clone(), 7, public.clone()).unwrap();
    assert!(back.codes.contains(&code));
    assert_eq!(
        group_transfer_content(seed.clone(), gid.clone(), 7, 0, 3).unwrap(),
        v.b("group_transfer_gen7_0_to_3")
    );
    let leave = group_leave_content(seed, gid.clone(), 7, 3).unwrap();
    assert_eq!(leave, v.b("group_leave_gen7_rank3"));
    assert_eq!(
        group_leave_verify(leave, gid, 8, public),
        Err(FfiError::BadSignature)
    );

    let padded = pad_message(b"abc".to_vec()).unwrap();
    assert_eq!(padded.len(), 228);
    assert_eq!(unpad_message(padded).unwrap(), b"abc");
    assert_eq!(sha256(b"abc".to_vec())[..4], [0xba, 0x78, 0x16, 0xbf]);
    assert_eq!(hmac_sha256(vec![], vec![]).len(), 32);
}
