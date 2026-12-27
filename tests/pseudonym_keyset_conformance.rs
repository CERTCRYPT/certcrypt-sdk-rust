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

//! Operation-scoped pseudonyms and the operation-key tree, against `pseudonym`
//! and `holder-keyset`.

mod common;

use capacity_artifacts::merkle::{
    compute_leaf_hash, compute_merkle_root, generate_inclusion_proof,
};
use capacity_artifacts::pseudonym::{derive, Domain};
use capacity_verify::holder_keyset::{HolderKeySet, OperationKey};

#[test]
fn pseudonyms_match() {
    let Some(v) = common::load("pseudonym") else {
        return;
    };
    for vector in common::arr(&v, "vectors") {
        let domain = match common::s(vector, "domain") {
            "holder" => Domain::Holder,
            "pool" => Domain::Pool,
            "authorization" => Domain::Authorization,
            other => panic!("unclassified pseudonym domain {other}"),
        };
        assert_eq!(
            derive(
                common::s(vector, "operation_salt_utf8").as_bytes(),
                domain,
                common::s(vector, "stable_id")
            ),
            common::s(vector, "expected_pseudonym_hex"),
            "{}",
            common::s(vector, "name")
        );
    }
}

fn keys(hexes: &[serde_json::Value]) -> Vec<OperationKey> {
    hexes
        .iter()
        .map(|h| OperationKey {
            public_key: hex::decode(h.as_str().unwrap()).unwrap(),
            secret_key: vec![],
        })
        .collect()
}

#[test]
fn key_trees_match() {
    let Some(v) = common::load("holder-keyset") else {
        return;
    };
    let leaves = common::arr(&v, "leaves");
    let hashes: Vec<String> = leaves
        .iter()
        .map(|l| {
            let h = compute_leaf_hash(&hex::decode(common::s(l, "public_key_bytes_hex")).unwrap());
            assert_eq!(h, common::s(l, "expected_leaf_hash"));
            h
        })
        .collect();
    assert_eq!(compute_merkle_root(&hashes), common::s(&v, "expected_root"));
    for p in common::arr(&v, "inclusion_proofs") {
        let i = p["leaf_index"].as_u64().unwrap() as usize;
        assert_eq!(
            serde_json::to_value(generate_inclusion_proof(&hashes, i)).unwrap(),
            p["sibling_hashes"]
        );
    }
    for tree in common::arr(&v, "trees") {
        let set = HolderKeySet::from_keys(keys(common::arr(tree, "public_keys_bytes_hex")))
            .expect("the vector tree is not empty");
        assert_eq!(set.root(), common::s(tree, "expected_root"));
        assert_eq!(set.len().to_string(), tree["tree_size"].to_string());
        for p in common::arr(tree, "inclusion_proofs") {
            let i = p["leaf_index"].as_u64().unwrap() as usize;
            let disclosure = set.disclosure(i).unwrap();
            assert_eq!(
                serde_json::to_value(&disclosure.inclusion_proof).unwrap(),
                p["sibling_hashes"]
            );
            assert!(disclosure.verify_membership(set.root()));
        }
    }
}
