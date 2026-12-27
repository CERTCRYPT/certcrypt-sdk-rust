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

//! Base certificates, context snapshot certificates and AI decision subjects:
//! what is signed, and that the signature verifies under its signer.

mod common;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use capacity_artifacts::canonical::canonicalize;
use capacity_artifacts::composite_sig::CompositeSignatureWire;
use capacity_artifacts::composite_sig::PROFILE_P256_MLDSA65;
use capacity_verify::composite::{verify_composite, CompositePublicKeys};
use certcrypt::ai_decision::*;
use certcrypt::base_certificate::*;
use certcrypt::collection_merkle::{
    collection_inclusion_proof, collection_merkle_root, CollectionLeafInput,
};
use certcrypt::digest::{digest_hex_bytes, digest_hex_text};
use certcrypt::keys::{IssuerKey, MasterSeed};
use certcrypt::subject::{
    compute_subject_commitment, subject_local_digest_hex, SUBJECT_AI_DECISION,
};
use serde_json::{json, Value};

const NONCE: &str = "abababababababababababababababababababababababababababababababab";

fn key() -> IssuerKey {
    IssuerKey::derive(&MasterSeed::from_bytes(&[5u8; 32]).unwrap(), "issuer:test").unwrap()
}

fn params() -> PayloadParams {
    PayloadParams {
        nonce_hex: NONCE.into(),
        issued_at: "2026-06-01T12:00:00Z".into(),
        system_id: "certcrypt".into(),
        rules_version: "rules/conformance".into(),
        root_id: None,
        context: None,
    }
}

/// The certificate verifies under the keys its signer block names, and its
/// digests are the ones a verifier recomputes.
fn assert_verifies(cert: &MintedCertificate) {
    let c = &cert.base_certificate;
    let p = &c["payload"];
    assert_eq!(c["schema"], CERTIFICATE_SCHEMA);
    assert_eq!(
        c["payload_canon_digest_hex"],
        digest_hex_bytes(&canonicalize(p).unwrap())
    );
    assert_eq!(
        cert.certificate_commitment_digest,
        digest_hex_bytes(&canonicalize(c).unwrap())
    );
    let anchor = &p["anchor"];
    let anchor_hex = digest_hex_bytes(&canonicalize(anchor).unwrap());
    assert_eq!(
        p["anchor_commitment_digest_hex"],
        digest_hex_text(&format!(
            "{}{anchor_hex}",
            anchor["nonce_hex"].as_str().unwrap()
        ))
    );
    let sig = &c["signatures"][0];
    assert_eq!(sig["role"], "issuer");
    assert_eq!(sig["sig_target"], "payload_canon_digest_hex");
    let wire: CompositeSignatureWire = serde_json::from_value(json!({
        "alg": sig["alg"], "mode": sig["mode"], "signatures": sig["signatures"],
    }))
    .unwrap();
    let classical = B64
        .decode(sig["signer"]["pub_p256_b64"].as_str().unwrap())
        .unwrap();
    let pqc = B64
        .decode(sig["signer"]["pub_mldsa_b64"].as_str().unwrap())
        .unwrap();
    verify_composite(
        PROFILE_P256_MLDSA65,
        c["payload_canon_digest_hex"].as_str().unwrap(),
        &wire,
        CompositePublicKeys {
            classical_pub: &classical,
            mldsa_pub: &pqc,
        },
    )
    .expect("the certificate verifies under its signer");
}

#[test]
fn a_certificate_commits_each_subject_in_order_and_verifies() {
    let subjects = [
        SubjectInput::material("subject.text/1", b"hello\n".to_vec()),
        SubjectInput::material("subject.binary/1", vec![0u8, 1, 2]),
    ];
    let (resolved, collections) = resolve_collection_subjects(&subjects, NONCE).unwrap();
    assert!(collections.is_empty());
    let cert = assemble_base_certificate(&key(), &resolved, &params()).unwrap();
    assert_verifies(&cert);
    let entries = cert.base_certificate["payload"]["anchor"]["subjects"]
        .as_array()
        .unwrap();
    for (entry, s) in entries.iter().zip(&resolved) {
        assert_eq!(entry["profile"], s.profile.as_str());
        let local = subject_local_digest_hex(&s.profile, &s.material).unwrap();
        assert_eq!(
            entry["commitment_digest_hex"],
            compute_subject_commitment(NONCE, &local)
        );
    }
    assert_eq!(
        cert.base_certificate["signatures"][0]["signer"]["id"],
        "issuer:test"
    );
    assert!(cert.base_certificate["payload"].get("context").is_none());
}

#[test]
fn a_collection_is_built_with_the_certificate_nonce_as_salt() {
    let leaf = |d: &[u8]| CollectionLeafInput {
        profile: "subject.binary/1".into(),
        data: d.to_vec(),
    };
    let subjects = [SubjectInput::leaves(vec![
        leaf(b"a"),
        leaf(b"b"),
        leaf(b"c"),
    ])];
    let (resolved, collections) = resolve_collection_subjects(&subjects, NONCE).unwrap();
    let c = &collections[0];
    assert_eq!(c.subject_index, 0);
    assert_eq!(
        c.descriptor["root"],
        collection_merkle_root(&c.leaf_hashes).unwrap()
    );
    collection_inclusion_proof(&c.leaf_hashes, 2).unwrap();
    let cert = assemble_base_certificate(&key(), &resolved, &params()).unwrap();
    assert_verifies(&cert);
    // The descriptor rides inside the signed subject entry.
    assert_eq!(
        cert.base_certificate["payload"]["anchor"]["subjects"][0]["collection"],
        c.descriptor
    );
    // Another nonce, another root.
    let other = "cd".repeat(32);
    let (_, again) = resolve_collection_subjects(&subjects, &other).unwrap();
    assert_ne!(again[0].descriptor["root"], c.descriptor["root"]);
}

#[test]
fn the_declared_context_is_signed_into_the_payload() {
    let mut p = params();
    let ctx = ConsistencyContext {
        snapshot_issuer_id: "acme".into(),
        snapshot_issuer_fingerprint_digest_hex: "ab".repeat(32),
        context_set_id: "ctx-1".into(),
    };
    p.context = Some(ctx);
    let (resolved, _) = resolve_collection_subjects(
        &[SubjectInput::material("subject.binary/1", b"x".to_vec())],
        NONCE,
    )
    .unwrap();
    let cert = assemble_base_certificate(&key(), &resolved, &p).unwrap();
    assert_verifies(&cert);
    assert_eq!(
        cert.base_certificate["payload"]["context"]["context_set_id"],
        "ctx-1"
    );
    p.context
        .as_mut()
        .unwrap()
        .snapshot_issuer_fingerprint_digest_hex = "AB".repeat(32);
    assert!(assemble_base_certificate(&key(), &resolved, &p).is_err());
}

#[test]
fn malformed_inputs_fail_before_signing() {
    let (one, _) = resolve_collection_subjects(
        &[SubjectInput::material("subject.binary/1", b"x".to_vec())],
        NONCE,
    )
    .unwrap();
    let k = key();
    let mut p = params();
    p.nonce_hex = "AB".repeat(32);
    assert!(assemble_base_certificate(&k, &one, &p).is_err());
    assert!(assemble_base_certificate(&k, &[], &params()).is_err());
    let mut p = params();
    p.issued_at = "2026-06-01T12:00:00.500Z".into();
    assert!(assemble_base_certificate(&k, &one, &p).is_err());
    // An instant works as well as a string, and must fall on a whole second.
    let mut p = params();
    p.issued_at = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
        .unwrap()
        .to_utc()
        .into();
    assert!(assemble_base_certificate(&k, &one, &p).is_ok());
    p.issued_at = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:00.5Z")
        .unwrap()
        .to_utc()
        .into();
    assert!(assemble_base_certificate(&k, &one, &p).is_err());
    let mut p = params();
    p.root_id = Some("xyz".into());
    assert!(assemble_base_certificate(&k, &one, &p).is_err());
    let (bad, _) = resolve_collection_subjects(
        &[SubjectInput::material("subject.invented/9", b"x".to_vec())],
        NONCE,
    )
    .unwrap();
    assert!(matches!(
        assemble_base_certificate(&k, &bad, &params()),
        Err(CertificateError::Subject { index: 0, .. })
    ));
    assert_eq!(
        compute_expires_at("2026-06-01T12:00:00Z", 3600).unwrap(),
        "2026-06-01T13:00:00Z"
    );
    assert!(compute_expires_at("2026-06-01T12:00:00Z", 0).is_err());
    let n = generate_nonce_hex().unwrap();
    assert!(capacity_artifacts::canonical::is_lower_hex_64(&n));
    assert_ne!(n, generate_nonce_hex().unwrap());
}

fn snapshot() -> Value {
    json!({
        "context_set_id": "ctx-1",
        "snapshot_id": "snap-1",
        "issued_at": "2026-01-01T00:00:00Z",
        "entries": [{
            "issuer_id": "acme",
            "pub_fingerprint_digest_hex": "00".repeat(32),
            "status": "active",
            "valid_from": "2026-01-01T00:00:00Z",
            "valid_to": null,
            "revoked_at": null
        }]
    })
}

#[test]
fn a_snapshot_certificate_carries_the_snapshot_and_one_committing_subject() {
    let cert = assemble_context_snapshot_certificate(&snapshot(), &key(), &params()).unwrap();
    assert_verifies(&cert);
    let p = &cert.base_certificate["payload"];
    assert_eq!(p["snapshot"], snapshot());
    let subjects = p["anchor"]["subjects"].as_array().unwrap();
    assert_eq!(subjects.len(), 1);
    assert_eq!(subjects[0]["profile"], "subject.context-snapshot/1");
    let local = digest_hex_bytes(&canonicalize(&snapshot()).unwrap());
    assert_eq!(
        subjects[0]["commitment_digest_hex"],
        digest_hex_text(&format!("{NONCE}{local}"))
    );
}

#[test]
fn a_snapshot_outside_the_ccvp_shape_is_refused() {
    let k = key();
    for mutate in [
        |s: &mut Value| s["snapshot_id"] = json!(""),
        |s: &mut Value| s["issued_at"] = json!("2026-01-01 00:00:00"),
        |s: &mut Value| s["entries"] = json!({}),
        |s: &mut Value| s["entries"][0]["pub_fingerprint_digest_hex"] = json!("zz"),
        |s: &mut Value| s["entries"][0]["valid_to"] = json!("tomorrow"),
        |s: &mut Value| s["entries"][0]["count"] = json!(3),
    ] {
        let mut s = snapshot();
        mutate(&mut s);
        assert!(
            assemble_context_snapshot_certificate(&s, &k, &params()).is_err(),
            "{s}"
        );
    }
    let mut p = params();
    p.context = Some(ConsistencyContext {
        snapshot_issuer_id: "acme".into(),
        snapshot_issuer_fingerprint_digest_hex: "ab".repeat(32),
        context_set_id: "ctx-1".into(),
    });
    assert!(assemble_context_snapshot_certificate(&snapshot(), &k, &p).is_err());
}

#[test]
fn issuer_key_fingerprints_match_the_ccvp_vectors() {
    let Some(v) = common::load("ccvp-consistency") else {
        return;
    };
    let keys = v["keys"].as_object().unwrap();
    assert!(!keys.is_empty());
    for (name, k) in keys {
        assert_eq!(
            issuer_key_fingerprint_hex(common::s(k, "pub_p256_b64"), common::s(k, "pub_mldsa_b64"))
                .unwrap(),
            common::s(k, "composite_key_fingerprint_digest_hex"),
            "{name}"
        );
    }
}

#[test]
fn ai_decision_parts_reproduce_the_vector_commitments() {
    let Some(v) = common::load("subject-ai-decision") else {
        return;
    };
    for vector in common::arr(&v, "vectors") {
        let record = &vector["decision_record"];
        let materials = &vector["part_materials"];
        for side in ["input", "output"] {
            for part in record[side].as_array().unwrap() {
                let built = build_ai_decision_part(&AiDecisionMaterialInput {
                    id: common::s(part, "id").into(),
                    role: common::s(part, "role").into(),
                    media_type: common::s(part, "media_type").into(),
                    profile: common::s(part, "profile").into(),
                    material: common::s(materials, common::s(part, "id"))
                        .as_bytes()
                        .to_vec(),
                    material_nonce_hex: Some(common::s(part, "material_nonce_hex").into()),
                })
                .unwrap();
                assert_eq!(&built.descriptor, part, "{}", common::s(vector, "name"));
            }
        }
    }
}

fn part(id: &str, role: &str, nonce: Option<String>) -> AiDecisionMaterialInput {
    AiDecisionMaterialInput {
        id: id.into(),
        role: role.into(),
        media_type: "text/plain".into(),
        profile: "subject.text/1".into(),
        material: format!("{id} material").into_bytes(),
        material_nonce_hex: nonce,
    }
}

fn decision(
    input: Vec<AiDecisionMaterialInput>,
    output: Vec<AiDecisionMaterialInput>,
) -> AiDecisionInput {
    AiDecisionInput {
        decision_id: "decision-1".into(),
        decided_at: "2026-06-17T10:30:00.000Z".into(),
        model: AiModel {
            id: "m".into(),
            provider: "p".into(),
            version: None,
        },
        observation_scope: ObservationScope::Client,
        input,
        output,
        decision: "approve".into(),
        parameters: None,
        context: None,
        started_at: None,
        actor_id: None,
        policy_ref: None,
    }
}

#[test]
fn an_ai_decision_subject_keeps_its_openings_private_and_certifies() {
    let built = build_ai_decision_subject(&decision(
        vec![part("prompt", "prompt", Some("aa".repeat(32)))],
        vec![part("answer", "answer", Some("bb".repeat(32)))],
    ))
    .unwrap();
    assert_eq!(
        built.materials.keys().collect::<Vec<_>>(),
        ["answer", "prompt"]
    );
    assert_eq!(
        built.materials["prompt"].material_nonce_hex,
        "aa".repeat(32)
    );
    assert_ne!(
        built.record["input"][0]["commitment_digest_hex"],
        built.record["output"][0]["commitment_digest_hex"]
    );
    assert_eq!(built.subject.profile, SUBJECT_AI_DECISION);
    let (resolved, _) =
        resolve_collection_subjects(std::slice::from_ref(&built.subject), NONCE).unwrap();
    assert_verifies(&assemble_base_certificate(&key(), &resolved, &params()).unwrap());
}

#[test]
fn ai_decision_nonces_are_fresh_and_never_reused() {
    let built = build_ai_decision_subject(&decision(
        vec![part("prompt", "prompt", None)],
        vec![part("answer", "answer", None)],
    ))
    .unwrap();
    assert_ne!(
        built.record["input"][0]["material_nonce_hex"],
        built.record["output"][0]["material_nonce_hex"]
    );
    let same = Some("aa".repeat(32));
    assert!(build_ai_decision_subject(&decision(
        vec![part("prompt", "prompt", same.clone())],
        vec![part("answer", "answer", same)]
    ))
    .is_err());
    // A decision time without milliseconds fails the profile before anything
    // is certified.
    let mut bad = decision(
        vec![part("prompt", "prompt", None)],
        vec![part("answer", "answer", None)],
    );
    bad.decided_at = "2026-06-17T10:30:00Z".into();
    assert!(matches!(
        build_ai_decision_subject(&bad),
        Err(AiDecisionError::Subject(_))
    ));
}

#[test]
fn timestamps_behave_as_in_the_other_sdks() {
    use certcrypt::rfc3339::{add_seconds, to_rfc3339_seconds_str};
    assert!(to_rfc3339_seconds_str("2026-02-30T00:00:00Z").is_err());
    assert!(to_rfc3339_seconds_str("2026-02-01T00:00:00+00:00").is_err());
    assert!(add_seconds("2026-02-30T00:00:00Z", 1).is_err());
    let random = certcrypt::generate_issuer_key("k").unwrap();
    assert_ne!(random.pub_p256_b64, key().pub_p256_b64);
}
