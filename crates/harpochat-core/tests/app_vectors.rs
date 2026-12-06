// SPDX-License-Identifier: Apache-2.0
//! The app's formats, against the vectors of its Kotlin code before v0.6.0
//! (`data/app-crypto-vectors.json`, every random input fixed). Each blob
//! must open and come out byte for byte the same when sealed again.

use harpochat_core::app::{self, group, pairing};
use serde_json::Value;

struct V(Value);

impl V {
    fn load() -> Self {
        Self(serde_json::from_str(include_str!("data/app-crypto-vectors.json")).unwrap())
    }
    fn s(&self, k: &str) -> &str {
        self.0[k].as_str().unwrap_or_else(|| panic!("{k}"))
    }
    fn bytes(&self, k: &str) -> Vec<u8> {
        hex::decode(self.s(k)).unwrap()
    }
    fn a<const N: usize>(&self, k: &str) -> [u8; N] {
        self.bytes(k).try_into().unwrap()
    }
    fn n(&self, k: &str) -> usize {
        self.0[k].as_u64().unwrap() as usize
    }
}

fn request(v: &V) -> pairing::PairRequest {
    pairing::PairRequest {
        ephemeral_public: v.a("in_b_ephemeral_public"),
        k_b: v.a("in_kB"),
        identity: v.a("in_b_identity"),
        one_time_key: v.a("in_b_one_time_key"),
        name: v.s("in_name_b").into(),
    }
}

#[test]
fn padding() {
    let v = V::load();
    for n in [0, 1, 226, 227, 1370] {
        assert_eq!(
            app::pad(&vec![0xAA; n]).unwrap().len(),
            v.n(&format!("pad_len_{n}"))
        );
    }
}

#[test]
fn pairing_keys_code_and_blobs() {
    let v = V::load();
    let s = v.a("in_secret_s");
    let nonce = v.a("in_nonce");

    let inv = pairing::invite_keys(&s);
    assert_eq!(inv.invite_id, v.s("pair_invite_id"));
    assert_eq!(inv.request_box, v.a("pair_request_box"));
    assert_eq!(inv.request_key, v.a("pair_request_key"));
    let resp = pairing::response_keys(&s, &v.a("in_kB"));
    assert_eq!(resp.response_box, v.a("pair_response_box"));
    assert_eq!(resp.response_key, v.a("pair_response_key"));

    assert_eq!(
        pairing::public_of(&v.a("in_a_ephemeral_private")),
        v.a::<32>("in_a_ephemeral_public")
    );
    assert_eq!(
        pairing::public_of(&v.a("in_b_ephemeral_private")),
        v.a::<32>("in_b_ephemeral_public")
    );

    let req = request(&v);
    let blob = v.bytes("pair_request_blob");
    assert!(pairing::open_request(&s, &blob).unwrap() == req);
    assert_eq!(pairing::seal_request_with(&s, &req, &nonce).unwrap(), blob);
    assert_eq!(pairing::sas(&s, &req), v.s("pair_sas"));

    let acc = pairing::PairAccept {
        ephemeral_public: v.a("in_a_ephemeral_public"),
        identity: v.a("in_a_identity"),
        prekey_message: v.bytes("in_olm_hello"),
        name: v.s("in_name_a").into(),
    };
    let blob = v.bytes("pair_accept_blob");
    assert!(pairing::open_accept(&s, &req.k_b, &blob).unwrap() == acc);
    assert_eq!(
        pairing::seal_accept_with(&s, &req.k_b, &acc, &nonce).unwrap(),
        blob
    );
}

#[test]
fn pairing_secrets_on_both_sides() {
    let v = V::load();
    let s = v.a("in_secret_s");
    let (id_a, id_b) = (v.a("in_a_identity"), v.a("in_b_identity"));
    let a = pairing::secrets(
        &s,
        &v.a("in_a_ephemeral_private"),
        &v.a("in_b_ephemeral_public"),
        true,
        &id_a,
        &id_b,
    )
    .unwrap();
    let b = pairing::secrets(
        &s,
        &v.a("in_b_ephemeral_private"),
        &v.a("in_a_ephemeral_public"),
        false,
        &id_a,
        &id_b,
    )
    .unwrap();
    for p in [&a, &b] {
        assert_eq!(p.root, v.a("pair_root"));
        assert_eq!(p.a2b_box, v.a("pair_a2b_box"));
        assert_eq!(p.b2a_box, v.a("pair_b2a_box"));
        assert_eq!(p.a2b_key, v.a("pair_a2b_key"));
        assert_eq!(p.b2a_key, v.a("pair_b2a_key"));
        assert_eq!(p.thread_id, v.s("pair_thread_id"));
    }
}

#[test]
fn contact_envelope() {
    let v = V::load();
    let key = v.a("pair_a2b_key");
    let blob = v.bytes("contact_envelope_blob");
    let body = v.bytes("contact_olm_body");
    assert_eq!(app::contact_open(&key, &blob).unwrap(), (1, body.clone()));
    assert_eq!(
        app::contact_seal_with(&key, 1, &body, &v.a("in_nonce")).unwrap(),
        blob
    );
}

#[test]
fn group_keys_blob_and_contents() {
    let v = V::load();
    let gid = v.a("group_id");
    let k = group::keys(&v.a("group_secret"), &gid);
    assert_eq!(k.group_box, v.a("group_box"));
    assert_eq!(k.envelope_key, v.a("group_envelope_key"));

    let seed = v.a("group_signing_seed");
    let public = v.a("group_signing_public");
    assert_eq!(group::signing_public(&seed), public);
    assert_eq!(
        group::subscriber_token(&seed, &k.group_box),
        v.a::<16>("group_subscriber_token")
    );

    let blob = v.bytes("group_blob");
    let content = v.bytes("group_content");
    assert_eq!(
        group::open(&k.envelope_key, &blob).unwrap(),
        (2, content.clone())
    );
    assert_eq!(
        group::seal_with(&k.envelope_key, 2, &content, &v.a("in_nonce")).unwrap(),
        blob
    );

    let megolm = v.bytes("group_session_key");
    let session = v.bytes("group_session_content_gen7_rank3");
    assert_eq!(
        group::session_content(&seed, &gid, 7, 3, &megolm).unwrap(),
        session
    );
    assert_eq!(
        group::session_verify(&session, &gid, 7, &public).unwrap(),
        (3, megolm)
    );

    let leave = v.bytes("group_leave_gen7_rank3");
    assert_eq!(group::leave_content(&seed, &gid, 7, 3), leave);
    assert_eq!(group::leave_verify(&leave, &gid, 7, &public), Ok(3));

    let transfer = v.bytes("group_transfer_gen7_0_to_3");
    assert_eq!(group::transfer_content(&seed, &gid, 7, 0, 3), transfer);
    assert_eq!(
        group::transfer_verify(&transfer, &gid, 7, &public),
        Ok((0, 3))
    );

    assert_eq!(
        group::recog_code(&v.a("pair_a2b_key"), &gid),
        v.a::<8>("group_recog_tag")
    );
}
