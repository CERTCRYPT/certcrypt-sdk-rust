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

//! `canonical_bytes(subject)` against the `subject-*` families.
//!
//! Where a vector carries the canonical bytes, the assertion is on the BYTES, not
//! only on their digest: a digest mismatch does not say which byte moved, and the
//! edge cases here (a lone CR, a folded header with a HTAB, an empty body) are
//! exactly where implementations drift.

mod common;

use certcrypt::digest::digest_hex_bytes;
use certcrypt::subject::{
    canonical_bytes_for_subject, compute_subject_commitment, SubjectError, SUBJECT_AI_DECISION,
    SUBJECT_BINARY, SUBJECT_COLLECTION, SUBJECT_CONTEXT_SNAPSHOT, SUBJECT_EMAIL, SUBJECT_TEXT,
};
use serde_json::Value;

fn json_bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

#[test]
fn raw_byte_profiles_match_canonical_bytes() {
    for (family, profile) in [
        ("subject-text", SUBJECT_TEXT),
        ("subject-email", SUBJECT_EMAIL),
    ] {
        let Some(v) = common::load(family) else {
            return;
        };
        let vectors = common::arr(&v, "vectors");
        assert!(!vectors.is_empty());
        for vector in vectors {
            let input = hex::decode(common::s(vector, "input_hex")).unwrap();
            let got = canonical_bytes_for_subject(profile, &input).unwrap();
            let name = common::s(vector, "name");
            assert_eq!(
                hex::encode(&got),
                common::s(vector, "canonical_hex"),
                "{family}: {name}"
            );
            assert_eq!(
                digest_hex_bytes(&got),
                common::s(vector, "subject_local_digest_hex"),
                "{family}: {name}"
            );
        }
    }
}

#[test]
fn binary_matches_digest_and_commitment() {
    let Some(v) = common::load("subject-binary") else {
        return;
    };
    let nonce = common::s(&v, "nonce_hex");
    for vector in common::arr(&v, "vectors") {
        let input = hex::decode(common::s(vector, "input_hex")).unwrap();
        let got = canonical_bytes_for_subject(SUBJECT_BINARY, &input).unwrap();
        assert_eq!(got, input, "binary is byte identity");
        let local = digest_hex_bytes(&got);
        assert_eq!(local, common::s(vector, "subject_local_digest_hex"));
        assert_eq!(
            compute_subject_commitment(nonce, &local),
            common::s(vector, "expected_commitment_digest_hex")
        );
    }
}

#[test]
fn binary_is_byte_identity_on_what_other_profiles_would_rewrite() {
    for raw in [
        &b""[..],
        b"\xef\xbb\xbfhello",
        b"a\x00b",
        b"line\rnext",
        b"\xff\xfe",
    ] {
        assert_eq!(
            canonical_bytes_for_subject(SUBJECT_BINARY, raw).unwrap(),
            raw
        );
    }
}

/// Positive vectors of a JSON profile: canonical UTF-8, local digest and, when
/// the family carries a nonce, the commitment.
fn check_json_positive(
    family: &str,
    profile: &str,
    list: &str,
    object_key: &str,
    canonical_key: &str,
    digest_key: &str,
) {
    let Some(v) = common::load(family) else {
        return;
    };
    let nonce = v["nonce_hex"].as_str();
    let cases = common::arr(&v, list);
    assert!(!cases.is_empty(), "{family}.{list} is empty");
    for case in cases {
        let name = common::s(case, "name");
        let got = canonical_bytes_for_subject(profile, &json_bytes(&case[object_key]))
            .unwrap_or_else(|e| panic!("{family}: {name}: {e}"));
        assert_eq!(
            std::str::from_utf8(&got).unwrap(),
            common::s(case, canonical_key),
            "{family}: {name}"
        );
        let local = digest_hex_bytes(&got);
        assert_eq!(local, common::s(case, digest_key), "{family}: {name}");
        if let (Some(nonce), Some(expected)) =
            (nonce, case["expected_commitment_digest_hex"].as_str())
        {
            assert_eq!(
                compute_subject_commitment(nonce, &local),
                expected,
                "{family}: {name}"
            );
        }
    }
}

/// Negative vectors of a JSON profile: each is refused, never canonicalized.
fn check_json_negative(family: &str, profile: &str, object_key: &str) {
    let Some(v) = common::load(family) else {
        return;
    };
    let cases = common::arr(&v, "negative_cases");
    assert!(!cases.is_empty(), "{family}.negative_cases is empty");
    for case in cases {
        assert_eq!(common::s(case, "expected_outcome"), "REJECTED");
        let got = canonical_bytes_for_subject(profile, &json_bytes(&case[object_key]));
        assert!(
            got.is_err(),
            "{family}: {} was accepted",
            common::s(case, "name")
        );
    }
}

#[test]
fn collection_vectors() {
    check_json_positive(
        "subject-collection",
        SUBJECT_COLLECTION,
        "vectors",
        "collection_subject",
        "expected_canonical_utf8",
        "expected_subject_local_digest_hex",
    );
    check_json_negative(
        "subject-collection",
        SUBJECT_COLLECTION,
        "collection_subject",
    );
}

#[test]
fn ai_decision_vectors() {
    check_json_positive(
        "subject-ai-decision",
        SUBJECT_AI_DECISION,
        "vectors",
        "decision_record",
        "expected_canonical_utf8",
        "expected_subject_local_digest_hex",
    );
    check_json_positive(
        "subject-ai-decision",
        SUBJECT_AI_DECISION,
        "positive_cases",
        "decision_record",
        "expected_canonical_bytes_utf8",
        "expected_digest_hex",
    );
    check_json_negative(
        "subject-ai-decision",
        SUBJECT_AI_DECISION,
        "decision_record",
    );
}

#[test]
fn context_snapshot_vectors() {
    check_json_positive(
        "subject-context-snapshot",
        SUBJECT_CONTEXT_SNAPSHOT,
        "vectors",
        "snapshot_object",
        "expected_canonical_utf8",
        "subject_local_digest_hex",
    );
    check_json_positive(
        "subject-context-snapshot",
        SUBJECT_CONTEXT_SNAPSHOT,
        "positive_cases",
        "snapshot_object",
        "expected_canonical_bytes_utf8",
        "expected_digest_hex",
    );
    check_json_negative(
        "subject-context-snapshot",
        SUBJECT_CONTEXT_SNAPSHOT,
        "snapshot_object",
    );
}

#[test]
fn ai_decision_refuses_a_utf8_bom() {
    assert!(canonical_bytes_for_subject(SUBJECT_AI_DECISION, b"\xef\xbb\xbf{}").is_err());
}

#[test]
fn json_subjects_canonicalize_the_value_not_the_source_bytes() {
    let Some(v) = common::load("subject-collection") else {
        return;
    };
    let subject = &common::arr(&v, "vectors")[0]["collection_subject"];
    let compact = serde_json::to_vec(subject).unwrap();
    let pretty = serde_json::to_vec_pretty(subject).unwrap();
    assert_eq!(
        canonical_bytes_for_subject(SUBJECT_COLLECTION, &compact).unwrap(),
        canonical_bytes_for_subject(SUBJECT_COLLECTION, &pretty).unwrap()
    );
}

#[test]
fn an_unsupported_profile_fails_closed() {
    assert_eq!(
        canonical_bytes_for_subject("subject.invented/9", b"x"),
        Err(SubjectError::UnsupportedProfile(
            "subject.invented/9".into()
        ))
    );
}

#[test]
fn invalid_utf8_is_refused_not_replaced() {
    assert!(canonical_bytes_for_subject(SUBJECT_COLLECTION, b"{\"a\":\"\xff\xfe\"}").is_err());
}
