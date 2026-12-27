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

//! Which primitive families this SDK accounts for, and why.
//!
//! The parity tests answer "do the bytes match?". This file answers the question
//! before it: "is anyone checking this family at all?". A family can be added to
//! the contract with no implementation reading it, and nothing fails; this check
//! makes that loud.
//!
//! The SDK is on the ISSUER side of the conformance role table: it mints
//! certificates and capacity evidence. Verifier-only families do not apply.

mod common;

use std::collections::BTreeSet;
use std::path::Path;

/// Families this SDK covers, each with the test file that reads its vectors.
const ACCOUNTED_FOR: &[(&str, &str)] = &[
    ("artifact-shape", "tests/artifact_shape_conformance.rs"),
    ("capacity-evidence", "tests/artifact_shape_conformance.rs"),
    ("ccvp-consistency", "tests/base_certificate.rs"),
    (
        "collection-merkle",
        "tests/collection_merkle_conformance.rs",
    ),
    ("composite-m-prime", "tests/signature_conformance.rs"),
    ("ecdsa-p256-deterministic", "tests/signature_conformance.rs"),
    ("holder-keyset", "tests/pseudonym_keyset_conformance.rs"),
    (
        "issuer-key-derivation",
        "tests/key_derivation_conformance.rs",
    ),
    ("key-derivation", "tests/key_derivation_conformance.rs"),
    ("original-material", "tests/artifact_shape_conformance.rs"),
    ("pseudonym", "tests/pseudonym_keyset_conformance.rs"),
    ("strict-json", "tests/strict_json_conformance.rs"),
    ("subject-ai-decision", "tests/subject_conformance.rs"),
    ("subject-binary", "tests/subject_conformance.rs"),
    ("subject-collection", "tests/subject_conformance.rs"),
    ("subject-context-snapshot", "tests/subject_conformance.rs"),
    ("subject-email", "tests/subject_conformance.rs"),
    ("subject-text", "tests/subject_conformance.rs"),
    ("submission-set", "tests/artifact_shape_conformance.rs"),
    (
        "submission-set-limits",
        "tests/artifact_shape_conformance.rs",
    ),
];

/// Families in the contract that do not apply here, each with the reason. An
/// entry starting with `GAP` is a construction this SDK performs and does not
/// yet check: named, so it stays a task rather than a surprise.
const OUT_OF_SCOPE: &[(&str, &str)] = &[
    ("composite-verification", "verifier-side: this SDK signs composites, it does not verify them"),
    ("independence-proof-signature", "composed and signed by the issuance service"),
    (
        "level1-binding",
        "the issuer receives a signed binding and carries it verbatim into the evidence; it neither rebuilds its bytes nor verifies its signature",
    ),
    ("manifest-resolution", "resolution is the verifier's and the node's"),
    ("operator-domain-binding", "an SDK never signs or registers domain-binding statements: the node does"),
    ("operator-receipt", "signed by a transporting node, not by an issuer SDK"),
    ("rules-domain", "the domain table is consumed through the artifacts, not resolved here"),
    ("settlement-preimages", "assembled by the settlement side"),
    (
        "verification-package",
        "an end-to-end golden whose proof and settlement material the system domain signs; this SDK assembles a package from those artifacts, it does not mint them",
    ),
];

#[test]
fn every_contract_family_is_classified_once() {
    let covered: BTreeSet<_> = ACCOUNTED_FOR.iter().map(|(f, _)| *f).collect();
    let excused: BTreeSet<_> = OUT_OF_SCOPE.iter().map(|(f, _)| *f).collect();
    assert!(
        covered.is_disjoint(&excused),
        "a family is both covered and excused"
    );
    assert!(
        OUT_OF_SCOPE.iter().all(|(_, why)| !why.starts_with("GAP")),
        "the recorded gaps changed"
    );
    let Some(primitives) = common::primitives() else {
        return;
    };
    let mut in_contract = BTreeSet::new();
    for entry in std::fs::read_dir(&primitives).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            in_contract.insert(entry.file_name().into_string().unwrap());
        }
    }
    let classified: BTreeSet<String> = covered.union(&excused).map(|s| s.to_string()).collect();
    let unclassified: Vec<_> = in_contract.difference(&classified).collect();
    assert!(
        unclassified.is_empty(),
        "families nobody classified: {unclassified:?}"
    );
    let dead: Vec<_> = covered
        .iter()
        .filter(|f| !in_contract.contains(**f))
        .collect();
    assert!(
        dead.is_empty(),
        "claims coverage of families the contract no longer has: {dead:?}"
    );
}

#[test]
fn every_named_test_file_exists_and_reads_its_family() {
    for (family, file) in ACCOUNTED_FOR {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|_| panic!("{family}: {file} does not exist"));
        assert!(
            text.contains(&format!("\"{family}\"")),
            "{file} never names {family}"
        );
    }
}
