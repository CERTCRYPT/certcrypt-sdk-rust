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

//! Capacity evidence and the commitment inclusion proof.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use capacity_artifacts::composite_sig::CompositeSignatureWire;
use capacity_artifacts::merkle::verify_inclusion_proof;
use capacity_artifacts::pseudonym::{derive, Domain};
use capacity_artifacts::Level1AuthorizationBinding;
use capacity_verify::holder_keyset::HolderKeySet;
use capacity_verify::mldsa;
use certcrypt::capacity_evidence::*;
use certcrypt::commitment_inclusion::*;
use certcrypt::keys::{holder_key_set_from_seed, MasterSeed};

fn ids(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("commitment-{i}")).collect()
}

#[test]
fn inclusion_proofs_verify_and_order_is_load_bearing() {
    let list = ids(5);
    let root = commitment_subtree_root(&list).unwrap();
    for i in 0..5 {
        let p = build_commitment_inclusion_proof(&list, i).unwrap();
        assert_eq!(p.commitment_id, list[i]);
        assert_eq!(p.commitment_index, i.to_string());
        assert_eq!(p.subtree_size, "5");
        assert!(verify_inclusion_proof(
            &p.commitment_leaf_hash,
            i,
            &p.commitment_siblings,
            &root,
            5
        ));
    }
    let shuffled = vec!["b".to_string(), "a".into(), "c".into()];
    let sorted = vec!["a".to_string(), "b".into(), "c".into()];
    assert_ne!(
        commitment_subtree_root(&shuffled).unwrap(),
        commitment_subtree_root(&sorted).unwrap()
    );
}

#[test]
fn inclusion_refuses_empty_and_out_of_range() {
    assert_eq!(
        build_commitment_inclusion_proof(&[], 0).unwrap_err(),
        InclusionError::Empty
    );
    assert!(matches!(
        build_commitment_inclusion_proof(&ids(2), 2),
        Err(InclusionError::OutOfRange { index: 2, len: 2 })
    ));
    assert_eq!(
        commitment_subtree_root(&[]).unwrap_err(),
        InclusionError::Empty
    );
}

fn level1(root: &str) -> SignedLevel1 {
    // The issuer receives this signed; any well-formed signature will do here,
    // since the SDK carries it verbatim and never checks it.
    let sig: CompositeSignatureWire = serde_json::from_value(serde_json::json!({
        "alg": "certcrypt-composite-p256-mldsa65-v1",
        "mode": "AND",
        "signatures": [
            {"alg": "ECDSA-P256-SHA3-256", "encoding": "raw-rs-64", "low_s": true, "sig_b64": "AA=="},
            {"alg": "ML-DSA-65", "sig_b64": "AA=="}
        ]
    }))
    .unwrap();
    SignedLevel1 {
        level1_binding: Level1AuthorizationBinding {
            system_id: "certcrypt".into(),
            rules_version: "rules/conformance".into(),
            system_root_fingerprint: "aa".repeat(32),
            authorized_role: "capacity_commitment_holder".into(),
            authorization_issuer_kid: "kid-1".into(),
            valid_from: "2026-01-01T00:00:00Z".into(),
            valid_until: "2027-01-01T00:00:00Z".into(),
            holder_key_set_root: root.into(),
        },
        level1_signature: sig,
    }
}

fn stable() -> StableIdentifiers {
    StableIdentifiers {
        holder_id: "holder-1".into(),
        pool_id: "pool-1".into(),
        authorization_id: "auth-1".into(),
    }
}

fn evidence(
    set: &HolderKeySet,
    l1: &SignedLevel1,
    st: &StableIdentifiers,
    salt: &[u8],
    leaf: usize,
) -> Result<capacity_artifacts::capacity_evidence::CapacityEvidence, EvidenceError> {
    assemble_evidence(&EvidenceParams {
        signed_level1: l1,
        certificate_commitment_digest: "cc".repeat(32),
        consumed_quantity: "5".into(),
        declared_effective_units: "1".into(),
        issued_at: "2026-06-01T00:00:00Z".into(),
        expires_at: "2026-06-01T06:00:00Z".into(),
        stable: st,
        key_set: set,
        leaf_index: leaf,
        operation_salt: salt,
    })
}

#[test]
fn evidence_is_zero_data_signed_and_unlinkable() {
    let set = holder_key_set_from_seed(&MasterSeed::from_bytes(&[3u8; 32]).unwrap(), 4).unwrap();
    let l1 = level1(set.root());
    let st = stable();
    let ev = evidence(&set, &l1, &st, &[0x11; 32], 0).unwrap();
    assert_eq!(ev.profile, "zero-data.unlinkable");
    assert_eq!(ev.operation_salt_hex, "11".repeat(32));
    assert_eq!(
        ev.projected_commitment.commitment_version,
        COMMITMENT_VERSION
    );
    assert_eq!(
        (ev.operation_key.leaf_index, ev.operation_key.tree_size),
        (0, 4)
    );
    assert!(ev.operation_key.verify_membership(set.root()));

    // The leaf key's signature covers the declared-order bytes.
    let sig = B64.decode(&ev.commitment_signature_b64).unwrap();
    let pk = ev.operation_key.public_key().unwrap();
    mldsa::verify_detached(
        &pk,
        &sig,
        &projected_commitment_signing_bytes(&ev.projected_commitment),
    )
    .unwrap();

    let salt = [0x11u8; 32];
    assert_eq!(
        ev.projected_commitment.holder_pseudonym,
        derive(&salt, Domain::Holder, "holder-1")
    );
    assert_eq!(
        ev.projected_commitment.pool_pseudonym,
        derive(&salt, Domain::Pool, "pool-1")
    );
    assert_eq!(
        ev.projected_commitment.authorization_pseudonym,
        derive(&salt, Domain::Authorization, "auth-1")
    );

    let text = serde_json::to_string(&ev).unwrap();
    for id in ["holder-1", "pool-1", "auth-1"] {
        assert!(!text.contains(id), "{id} leaked into the evidence");
    }
    let other = evidence(&set, &l1, &st, &[0x22; 32], 1).unwrap();
    assert_ne!(
        other.projected_commitment.holder_pseudonym,
        ev.projected_commitment.holder_pseudonym
    );
    assert_ne!(evidence_digest_hex(&other), evidence_digest_hex(&ev));
}

#[test]
fn evidence_refuses_a_key_set_the_level1_does_not_authorize() {
    let set = holder_key_set_from_seed(&MasterSeed::from_bytes(&[3u8; 32]).unwrap(), 2).unwrap();
    let l1 = level1(&"ee".repeat(32));
    assert!(matches!(
        evidence(&set, &l1, &stable(), &[1; 32], 0),
        Err(EvidenceError::RootMismatch { .. })
    ));
    let l1 = level1(set.root());
    assert_eq!(
        evidence(&set, &l1, &stable(), &[1; 32], 2).unwrap_err(),
        EvidenceError::LeafOutOfRange(2)
    );
}

#[test]
fn commitment_leaf_hash_is_declared_order_and_matches_the_proof() {
    let list = ids(3);
    let p = build_commitment_inclusion_proof(&list, 1).unwrap();
    assert_eq!(commitment_leaf_hash(&list[1]), p.commitment_leaf_hash);
    // Sorting the keys would put commitment_id first and change the hash.
    let sorted = capacity_artifacts::merkle::compute_leaf_hash(
        br#"{"commitment_id":"commitment-1","v":"ccab1-commit"}"#,
    );
    assert_ne!(commitment_leaf_hash(&list[1]), sorted);
}

#[test]
fn leaf_signing_and_seed_roots() {
    use certcrypt::keys::{holder_key_set_root_from_seed, sign_with_leaf};
    let seed = MasterSeed::from_bytes(&[3u8; 32]).unwrap();
    let set = holder_key_set_from_seed(&seed, 2).unwrap();
    assert_eq!(holder_key_set_root_from_seed(&seed, 2).unwrap(), set.root());
    let sig = sign_with_leaf(&set, 1, b"m").unwrap();
    mldsa::verify_detached(&set.key(1).unwrap().public_key, &sig, b"m").unwrap();
    assert!(sign_with_leaf(&set, 2, b"m").is_err());
}
