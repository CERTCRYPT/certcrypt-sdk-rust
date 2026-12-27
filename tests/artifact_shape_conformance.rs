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

//! The preimages this SDK signs and the material it commits to, against
//! `artifact-shape`, `capacity-evidence`, `original-material`, `submission-set`
//! and `submission-set-limits`.
//!
//! A field too many in a signed preimage, the binary digests concatenated where
//! the hex strings belong, a cap off by one: each leaves every local digest
//! internally correct, and only a verifier rebuilding the bytes notices.

mod common;

use capacity_artifacts::canonical::canonicalize;
use capacity_artifacts::capacity_evidence::ProjectedCommitment;
use certcrypt::capacity_evidence::*;
use certcrypt::digest::digest_hex_bytes;
use certcrypt::subject::compute_subject_commitment;
use serde_json::Value;

fn projected(v: &Value) -> ProjectedCommitment {
    serde_json::from_value(v["projected_commitment"].clone()).unwrap()
}

#[test]
fn projected_commitment_field_set_and_bytes_match() {
    let (Some(shape), Some(evidence)) = (
        common::load("artifact-shape"),
        common::load("capacity-evidence"),
    ) else {
        return;
    };
    let entry = common::arr(&shape, "artifacts")
        .iter()
        .find(|a| a["artifact"] == "capacity.evidence/1 — projected commitment")
        .expect("the contract names the projected commitment");
    let bytes = projected_commitment_signing_bytes(&projected(&evidence));
    // Field ORDER matters: this artifact is signed in declared order.
    let text = std::str::from_utf8(&bytes).unwrap();
    let order: Vec<String> = entry["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap().to_owned())
        .collect();
    let mut at = 0;
    for f in &order {
        let pos = text[at..]
            .find(&format!("\"{f}\":"))
            .unwrap_or_else(|| panic!("{f} missing or out of order"));
        at += pos + 1;
    }
    let emitted: serde_json::Map<String, Value> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(emitted.len(), order.len(), "a field added or dropped");
    assert_eq!(text, common::s(&evidence, "expected_signing_bytes_utf8"));
    assert_eq!(
        digest_hex_bytes(&bytes),
        common::s(&evidence, "expected_signing_bytes_digest")
    );
    // And they are NOT the RFC 8785 bytes.
    assert_ne!(
        bytes,
        canonicalize(&evidence["projected_commitment"]).unwrap()
    );
}

#[test]
fn subject_commitments_match_and_the_named_mistake_does_not() {
    let Some(v) = common::load("original-material") else {
        return;
    };
    let nonce = common::s(&v, "nonce_hex");
    for s in common::arr(&v, "subjects") {
        let local = common::s(s, "expected_subject_local_digest_hex");
        assert_eq!(
            compute_subject_commitment(nonce, local),
            common::s(s, "expected_commitment_digest_hex")
        );
        let mut raw = hex::decode(nonce).unwrap();
        raw.extend(hex::decode(local).unwrap());
        assert_ne!(
            digest_hex_bytes(&raw),
            common::s(s, "expected_commitment_digest_hex")
        );
    }
}

#[test]
fn submission_set_id_recomputes() {
    let Some(v) = common::load("submission-set") else {
        return;
    };
    let path = common::primitives()
        .unwrap()
        .join("submission-set")
        .join(common::s(&v, "submission_set_artifact_path"));
    let mut full: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    // A set cannot commit to a value derived from itself: the id is the digest
    // of the set with the id removed.
    full.as_object_mut().unwrap().remove("submission_set_id");
    assert_eq!(
        digest_hex_bytes(&canonicalize(&full).unwrap()),
        common::s(&v, "expected_submission_set_id")
    );
}

#[test]
fn the_member_cap_and_system_id_are_the_contracts() {
    let (Some(limits), Some(evidence)) = (
        common::load("submission-set-limits"),
        common::load("capacity-evidence"),
    ) else {
        return;
    };
    assert_eq!(
        MAX_SUBMISSION_SET_MEMBERS as u64,
        limits["member_cap"]["max_submission_set_members"]
            .as_u64()
            .unwrap()
    );
    for case in common::arr(&limits, "cardinality_cases") {
        let n = case["member_count"].as_u64().unwrap() as usize;
        let got = assert_submission_set_within_bound(n);
        match common::s(case, "expected_outcome") {
            "admitted" => assert!(got.is_ok(), "{}", common::s(case, "name")),
            _ => assert!(got.is_err(), "{}", common::s(case, "name")),
        }
    }
    assert_eq!(
        evidence["projected_commitment"]["system_id"],
        limits["system_constants"]["system_id"]["value"]
    );
}
