// Copyright © 2025-2026 CERTCRYPT, Inc., its affiliates or licensors. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The collection fold against the `collection-merkle` family.
//!
//! The vectors include odd widths (3 and 5 leaves) and a 1024-leaf tree. Odd
//! widths are where a fold goes wrong: the lone right-edge node is promoted
//! unchanged and contributes NO sibling. Emitting one there, or hashing the lone
//! node with itself, gives a different root and a proof that verifies nothing.

mod common;

use certcrypt::collection_merkle::*;
use certcrypt::subject::canonical_bytes_for_subject;
use serde_json::Value;

fn vectors() -> Vec<(String, Value)> {
    let Some(p) = common::primitives() else {
        return vec![];
    };
    let dir = p.join("collection-merkle");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("vector-") && n.ends_with(".json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no collection-merkle vectors");
    files
        .into_iter()
        .map(|f| {
            let v = common::load_file("collection-merkle", &f).unwrap();
            (f, v)
        })
        .collect()
}

fn leaf_hashes(v: &Value) -> Vec<String> {
    let salt = hex::decode(common::s(v, "collection_salt_hex")).unwrap();
    let profile = common::s(v, "leaf_profile");
    common::arr(v, "leaves_hex")
        .iter()
        .map(|l| {
            let raw = hex::decode(l.as_str().unwrap()).unwrap();
            let canonical = canonical_bytes_for_subject(profile, &raw).unwrap();
            collection_leaf_hash(&salt, profile, &canonical).unwrap()
        })
        .collect()
}

#[test]
fn roots_match() {
    for (name, v) in vectors() {
        assert_eq!(common::s(&v, "commitment_scheme"), COLLECTION_MERKLE_SCHEME);
        let hashes = leaf_hashes(&v);
        assert_eq!(
            hashes.len().to_string(),
            common::s(&v, "declared_cardinality"),
            "{name}"
        );
        assert_eq!(
            collection_merkle_root(&hashes).unwrap(),
            common::s(&v, "root"),
            "{name}"
        );
    }
}

#[test]
fn inclusion_proofs_match() {
    for (name, v) in vectors() {
        let hashes = leaf_hashes(&v);
        for entry in common::arr(&v, "inclusion_proofs") {
            let index: usize = common::s(entry, "leaf_index").parse().unwrap();
            let expected: Vec<String> = entry
                .get("sibling_hashes")
                .or_else(|| entry.get("siblings"))
                .and_then(Value::as_array)
                .unwrap()
                .iter()
                .map(|h| h.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(
                collection_inclusion_proof(&hashes, index).unwrap(),
                expected,
                "{name} leaf {index}"
            );
        }
    }
}

#[test]
fn every_proof_replays_to_the_root() {
    for (name, v) in vectors() {
        let hashes = leaf_hashes(&v);
        for index in 0..hashes.len() {
            let mut siblings = collection_inclusion_proof(&hashes, index)
                .unwrap()
                .into_iter();
            let (mut acc, mut idx, mut width) = (hashes[index].clone(), index, hashes.len());
            while width > 1 {
                if idx != width - 1 || width.is_multiple_of(2) {
                    let sib = siblings.next().unwrap();
                    acc = if idx.is_multiple_of(2) {
                        collection_node_hash(&acc, &sib).unwrap()
                    } else {
                        collection_node_hash(&sib, &acc).unwrap()
                    };
                }
                idx /= 2;
                width = width.div_ceil(2);
            }
            assert!(
                siblings.next().is_none(),
                "{name} leaf {index}: unused siblings"
            );
            assert_eq!(acc, common::s(&v, "root"), "{name} leaf {index}");
        }
    }
}

#[test]
fn edge_cases() {
    let h = "ab".repeat(32);
    assert_eq!(collection_merkle_root(std::slice::from_ref(&h)).unwrap(), h);
    assert_eq!(collection_merkle_root(&[]), Err(CollectionError::Empty));
    assert_eq!(
        collection_leaf_hash(b"", "subject.binary/1", b"x"),
        Err(CollectionError::EmptySalt)
    );
    assert_eq!(
        collection_inclusion_proof(&[h.clone(), "cd".repeat(32)], 2),
        Err(CollectionError::IndexOutOfRange(2))
    );
}

#[test]
fn built_descriptor_shape() {
    let leaf = |p: &str, d: &[u8]| CollectionLeafInput {
        profile: p.into(),
        data: d.to_vec(),
    };
    let built = build_collection(
        &[1u8; 32],
        &[
            leaf("subject.binary/1", b"one"),
            leaf("subject.text/1", b"two\r\n"),
            leaf("subject.binary/1", b"three"),
        ],
    )
    .unwrap();
    let d = &built.descriptor;
    assert_eq!(d["commitment_scheme"], COLLECTION_MERKLE_SCHEME);
    assert_eq!(d["declared_cardinality"], "3");
    let leaves = d["leaves"].as_array().unwrap();
    let digests: Vec<_> = leaves
        .iter()
        .map(|l| l["commitment_digest_hex"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(digests, built.leaf_hashes);
    assert_eq!(
        d["root"],
        collection_merkle_root(&built.leaf_hashes).unwrap()
    );
    let profiles: Vec<_> = leaves
        .iter()
        .map(|l| l["profile"].as_str().unwrap())
        .collect();
    assert_eq!(
        profiles,
        ["subject.binary/1", "subject.text/1", "subject.binary/1"]
    );
    // The descriptor satisfies its own profile's precondition.
    canonical_bytes_for_subject("subject.collection/1", &serde_json::to_vec(d).unwrap()).unwrap();
}
