// SPDX-License-Identifier: Apache-2.0
//! Frozen vectors of the attachment format (`test-vectors/attachment-v1.json`).
//!
//! A chunk is 32 020 bytes, so the file keeps each chunk's SHA-256, and
//! the first and last chunk in full for the 1 000-byte case only. Regenerate (only for a new format
//! version) with `REGEN_ATTACHMENT_VECTORS=1 cargo test --test attachment_vectors`.

use harpochat_core::attachment::{open, seal_with_key, Bucket, CHUNK_BLOB_LEN};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test-vectors/attachment-v1.json"
);

fn plaintext(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn cases() -> Vec<([u8; 32], usize, Bucket)> {
    vec![
        ([0x11; 32], 0, Bucket::K256),
        ([0x22; 32], 1000, Bucket::K256),
        ([0x33; 32], 262_144, Bucket::K256),
        ([0x44; 32], 300_000, Bucket::M1),
    ]
}

fn bucket_name(b: Bucket) -> &'static str {
    match b {
        Bucket::K256 => "K256",
        Bucket::M1 => "M1",
        Bucket::M4 => "M4",
    }
}

fn generate() -> Value {
    let vectors: Vec<Value> = cases()
        .into_iter()
        .map(|(key, len, bucket)| {
            let chunks = seal_with_key(&key, &plaintext(len), bucket).unwrap();
            let mut v = json!({
                "key": hex::encode(key),
                "plaintext_len": len,
                "bucket": bucket_name(bucket),
                "chunk_count": chunks.len(),
                "chunk_sha256": chunks.iter().map(|c| hex::encode(Sha256::digest(c))).collect::<Vec<_>>(),
            });
            // Whole chunks for one case only (32 020 bytes each).
            if len == 1000 {
                v["first_chunk"] = json!(hex::encode(&chunks[0]));
                v["last_chunk"] = json!(hex::encode(chunks.last().unwrap()));
            }
            v
        })
        .collect();
    json!({
        "format": "attachment v1",
        "plaintext": "byte i = i mod 251",
        "chunk_blob_len": CHUNK_BLOB_LEN,
        "vectors": vectors,
    })
}

#[test]
fn attachment_vectors_are_stable() {
    let fresh = generate();
    if std::env::var_os("REGEN_ATTACHMENT_VECTORS").is_some() {
        std::fs::write(PATH, serde_json::to_string_pretty(&fresh).unwrap() + "\n").unwrap();
    }
    let frozen: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    assert_eq!(frozen, fresh, "attachment format changed");
    // And the frozen whole chunks open.
    for (v, (key, len, bucket)) in frozen["vectors"].as_array().unwrap().iter().zip(cases()) {
        let Some(first) = v["first_chunk"].as_str() else {
            continue;
        };
        let mut chunks = seal_with_key(&key, &plaintext(len), bucket).unwrap();
        chunks[0] = hex::decode(first).unwrap();
        *chunks.last_mut().unwrap() = hex::decode(v["last_chunk"].as_str().unwrap()).unwrap();
        assert_eq!(open(&key, &chunks).unwrap(), plaintext(len));
    }
}
