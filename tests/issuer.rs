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

//! The issuer core: configuration, activation, proofs, prepare and submission.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use capacity_artifacts::Level1AuthorizationBinding;
use capacity_verify::capacity_evidence::{verify_capacity_evidence, CapacityVerdict};
use capacity_verify::{composite, ecdsa_p256, mldsa};
use certcrypt::capacity_evidence::SignedLevel1;
use certcrypt::*;
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};

const RULES: &str = "rules/conformance";
const FINGERPRINT: &str = "abababababababababababababababababababababababababababababababab";

fn seed() -> MasterSeed {
    MasterSeed::from_bytes(&[7u8; 32]).unwrap()
}

/// The system domain that signs Level-1 bindings in these tests.
struct SystemDomain {
    mldsa_pk: Vec<u8>,
    mldsa_sk: Vec<u8>,
    p256: p256::ecdsa::SigningKey,
}

impl SystemDomain {
    fn new() -> Self {
        let (mldsa_pk, mldsa_sk) = mldsa::keypair_from_seed(&[0x44u8; 32]).unwrap();
        Self {
            mldsa_pk,
            mldsa_sk,
            p256: ecdsa_p256::signing_key_from_seed(&[0x33u8; 32]),
        }
    }

    fn p256_pk(&self) -> Vec<u8> {
        ecdsa_p256::public_key_sec1(&self.p256, false)
    }

    fn sign(&self, root: &str) -> SignedLevel1 {
        let binding = Level1AuthorizationBinding {
            system_id: "certcrypt".into(),
            rules_version: RULES.into(),
            system_root_fingerprint: FINGERPRINT.into(),
            authorized_role: "capacity_commitment_holder".into(),
            authorization_issuer_kid: "kid-1".into(),
            valid_from: "2026-01-01T00:00:00Z".into(),
            valid_until: "2100-01-01T00:00:00Z".into(),
            holder_key_set_root: root.into(),
        };
        let digest = hex::encode(Sha3_256::digest(binding.signing_bytes().unwrap()));
        let level1_signature =
            composite::composite_sign_p256(&digest, &self.p256, &self.mldsa_sk).unwrap();
        SignedLevel1 {
            level1_binding: binding,
            level1_signature,
        }
    }
}

fn builder() -> IssuerBuilder {
    Issuer::builder(seed(), RULES, "certcrypt", FINGERPRINT)
}

/// An issuer holding a binding signed for its own root.
fn bound(builder: IssuerBuilder) -> (Issuer, SystemDomain) {
    let domain = SystemDomain::new();
    let unbound = builder.build().unwrap();
    let level1 = domain.sign(unbound.keyset_root());
    unbound.adopt_activation(ActivationResult {
        signed_level1: level1,
        holder_id: "holder-1".into(),
        pool_id: "pool-1".into(),
        status: ActivationStatus::Redeemed,
    });
    (unbound, domain)
}

fn text_subject() -> SubjectInput {
    SubjectInput::material(SUBJECT_TEXT, b"hello".to_vec())
}

fn message_of(err: impl std::fmt::Display) -> String {
    err.to_string()
}

// --- the per-request proof message ---------------------------------------------

// The same vector is asserted by the node and by the JavaScript and Python SDKs.
#[test]
fn the_issuer_proof_message_matches_the_shared_vector() {
    assert_eq!(
        issuer_auth_message(
            "1700000000000.abc",
            "post",
            "http://127.0.0.1:4041/v1/issue",
            b"{}"
        )
        .unwrap(),
        "certcrypt:issuer-auth:1|1700000000000.abc|127.0.0.1:4041|POST /v1/issue|\
         840eb7aa2a9935de63366bacbe9d97e978a859e93dc792a0334de60ed52f8e99"
    );
    // A default port is not part of the host; the query is part of the path.
    assert_eq!(
        issuer_auth_message(
            "1.x",
            "GET",
            "https://node.example/v1/emissions/unresolved?since=0",
            b""
        )
        .unwrap(),
        "certcrypt:issuer-auth:1|1.x|node.example|GET /v1/emissions/unresolved?since=0|\
         a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    let explicit = issuer_auth_message("1.x", "GET", "https://node.example:443/v1/x", b"").unwrap();
    assert_eq!(explicit.split('|').nth(2), Some("node.example"));
    assert!(issuer_auth_message("1.x", "GET", "not a url", b"").is_err());
}

// --- construction ----------------------------------------------------------------

#[test]
fn an_unimplemented_rules_domain_is_refused_at_construction() {
    let err = Issuer::builder(seed(), "rules/does-not-exist", "certcrypt", FINGERPRINT)
        .commitment_ttl_seconds(86_400)
        .build()
        .unwrap_err();
    assert!(message_of(&err).contains("does not implement rules_version"));
}

#[test]
fn registration_admits_a_domain_and_refuses_what_is_not_one() {
    assert_eq!(register_rules_domain(""), Err(RulesDomainError::Empty));
    assert!(matches!(
        register_rules_domain("private/x"),
        Err(RulesDomainError::NotARulesDomain(_))
    ));
    // An unregistered domain stays refused while others are registered.
    register_rules_domain("rules/test-registered").unwrap();
    assert!(
        Issuer::builder(seed(), "rules/test-other", "certcrypt", FINGERPRINT)
            .build()
            .is_err()
    );
    let issuer = Issuer::builder(seed(), "rules/test-registered", "certcrypt", FINGERPRINT)
        .build()
        .unwrap();
    assert_eq!(issuer.rules_version(), "rules/test-registered");
    assert!(implemented_rules_versions().contains(&"rules/test-registered".to_owned()));
}

#[test]
fn a_registered_domain_without_a_published_ttl_needs_one_to_prepare() {
    register_rules_domain("rules/test-no-ttl").unwrap();
    let (issuer, _) = bound(Issuer::builder(
        seed(),
        "rules/test-no-ttl",
        "certcrypt",
        FINGERPRINT,
    ));
    let err = issuer
        .prepare(PrepareRequest::new(vec![text_subject()]))
        .unwrap_err();
    assert!(message_of(&err).contains("no commitment TTL"));
}

#[test]
fn unlinkable_mode_refuses_a_tree_of_one_leaf() {
    let err = builder()
        .mode(IssuerMode::Unlinkable)
        .tree_size(1)
        .leaf_store(Arc::new(InMemoryLeafStore::new()))
        .build()
        .unwrap_err();
    assert_eq!(
        message_of(err),
        "unlinkable mode needs a tree_size >= 2 (a distinct leaf per cert)"
    );
}

#[test]
fn unlinkable_mode_refuses_construction_without_a_leaf_store() {
    let err = builder()
        .mode(IssuerMode::Unlinkable)
        .tree_size(4)
        .build()
        .unwrap_err();
    assert!(message_of(err).contains(
        "requires a leaf_store: each commitment must be signed with a leaf never used before"
    ));
}

#[test]
fn a_commitment_ttl_of_zero_is_refused_at_construction() {
    let err = builder().commitment_ttl_seconds(0).build().unwrap_err();
    assert!(message_of(err).contains("must be a positive whole number of seconds"));
}

#[test]
fn stable_mode_is_the_default_and_needs_no_leaf_store() {
    let issuer = builder().build().unwrap();
    assert_eq!(issuer.mode(), IssuerMode::Stable);
    assert_eq!(issuer.key_set().len(), 1);
}

#[test]
fn the_default_issuer_key_id_is_derived_from_the_root() {
    let issuer = builder().build().unwrap();
    assert_eq!(
        issuer.issuer_key().id,
        format!("issuer:{}", &issuer.keyset_root()[..32])
    );
}

#[test]
fn the_in_memory_leaf_store_never_repeats_an_index() {
    let store = InMemoryLeafStore::new();
    let drawn: Vec<u64> = (0..5).map(|_| store.next_leaf().unwrap()).collect();
    assert_eq!(drawn, vec![0, 1, 2, 3, 4]);
}

// --- activation -------------------------------------------------------------------

#[test]
fn the_activation_request_proves_possession_of_the_root_it_binds() {
    let issuer = builder().integration_key("ik-1").build().unwrap();
    let request = issuer.activation_request().unwrap();
    assert_eq!(request.code, "ik-1");
    assert_eq!(request.holder_key_set_root, issuer.keyset_root());
    assert_eq!(request.valid_until, FAR_FUTURE);
    assert!(request
        .key_set_disclosure
        .verify_membership(&request.holder_key_set_root));
    let pk = B64
        .decode(&request.key_set_disclosure.public_key_b64)
        .unwrap();
    let sig = B64.decode(&request.key_set_possession_b64).unwrap();
    let message = format!("certcrypt:activate:1|ik-1|{}", issuer.keyset_root());
    assert_eq!(request.possession_message(), message);
    mldsa::verify_detached(&pk, &sig, message.as_bytes()).unwrap();
    // No valid_from: the service fixes it.
    let wire = serde_json::to_value(&request).unwrap();
    assert!(wire.get("valid_from").is_none());
    assert_eq!(wire["rules_version"], RULES);
    assert_eq!(wire["system_root_fingerprint"], FINGERPRINT);
}

#[test]
fn without_an_integration_key_activation_says_what_is_missing() {
    let err = builder().build().unwrap().activation_request().unwrap_err();
    assert!(matches!(err, IssuerError::NotActivated(_)));
    assert!(message_of(err).contains("provide integration_key"));
}

#[test]
fn activation_adopts_the_bound_holder_and_keeps_a_configured_pool() {
    let issuer = builder()
        .holder_id("configured")
        .pool_id("pool-configured")
        .build()
        .unwrap();
    let level1 = SystemDomain::new().sign(issuer.keyset_root());
    issuer.adopt_activation(ActivationResult {
        signed_level1: level1.clone(),
        holder_id: "holder-bound".into(),
        pool_id: "pool-bound".into(),
        status: ActivationStatus::AlreadyConsumedSameRoot,
    });
    assert_eq!(issuer.binding(), Some(level1));
    assert_eq!(issuer.holder_id().as_deref(), Some("holder-bound"));
    assert_eq!(issuer.pool_id().as_deref(), Some("pool-configured"));
}

#[derive(Default)]
struct MemoryBindingStore {
    entry: Mutex<Option<BindingStoreEntry>>,
}

impl BindingStore for MemoryBindingStore {
    fn load(&self) -> Result<Option<BindingStoreEntry>, StoreError> {
        Ok(self.entry.lock().unwrap().clone())
    }
    fn save(&self, entry: &BindingStoreEntry) -> Result<(), StoreError> {
        *self.entry.lock().unwrap() = Some(entry.clone());
        Ok(())
    }
}

struct FailingBindingStore;

impl BindingStore for FailingBindingStore {
    fn load(&self) -> Result<Option<BindingStoreEntry>, StoreError> {
        Err("unavailable".into())
    }
    fn save(&self, _: &BindingStoreEntry) -> Result<(), StoreError> {
        Err("unavailable".into())
    }
}

#[test]
fn a_stored_binding_is_restored_with_its_two_identifiers() {
    let store = Arc::new(MemoryBindingStore::default());
    let warm = builder().binding_store(store.clone()).build().unwrap();
    assert_eq!(
        warm.restore_binding(),
        None,
        "an empty store restores nothing"
    );
    let level1 = SystemDomain::new().sign(warm.keyset_root());
    warm.adopt_activation(ActivationResult {
        signed_level1: level1.clone(),
        holder_id: "holder-1".into(),
        pool_id: "pool-1".into(),
        status: ActivationStatus::Redeemed,
    });
    assert!(
        store.entry.lock().unwrap().is_some(),
        "activation fills the store"
    );

    // A new process with the same store needs no activation.
    let cold = builder().binding_store(store).build().unwrap();
    assert_eq!(cold.restore_binding(), Some(level1));
    assert_eq!(cold.holder_id().as_deref(), Some("holder-1"));
    assert_eq!(cold.pool_id().as_deref(), Some("pool-1"));
}

#[test]
fn a_failing_binding_store_costs_an_activation_not_an_error() {
    let issuer = builder()
        .binding_store(Arc::new(FailingBindingStore))
        .build()
        .unwrap();
    assert_eq!(issuer.restore_binding(), None);
    let level1 = SystemDomain::new().sign(issuer.keyset_root());
    // Saving fails silently; the binding is still adopted.
    issuer.adopt_activation(ActivationResult {
        signed_level1: level1.clone(),
        holder_id: "holder-1".into(),
        pool_id: "pool-1".into(),
        status: ActivationStatus::Redeemed,
    });
    assert_eq!(issuer.restore_binding(), Some(level1));
}

// --- reading the activation answer -----------------------------------------------

fn activation_body() -> Value {
    let level1 = SystemDomain::new().sign(&"cd".repeat(32));
    json!({
        "level1_binding": level1.level1_binding,
        "level1_signature": level1.level1_signature,
        "holder_id": "holder-1",
        "pool_id": "pool-1",
        "status": "redeemed",
    })
}

fn refusal(body: &Value) -> String {
    message_of(parse_activation_response(body.to_string().as_bytes()).unwrap_err())
}

#[test]
fn a_well_formed_activation_is_read() {
    let result = parse_activation_response(activation_body().to_string().as_bytes()).unwrap();
    assert_eq!(result.holder_id, "holder-1");
    assert_eq!(result.pool_id, "pool-1");
    assert_eq!(result.status, ActivationStatus::Redeemed);
    let mut replay = activation_body();
    replay["status"] = json!("already_consumed_same_root");
    let result = parse_activation_response(replay.to_string().as_bytes()).unwrap();
    assert_eq!(result.status, ActivationStatus::AlreadyConsumedSameRoot);
}

#[test]
fn an_activation_missing_a_field_is_refused_naming_it() {
    for field in ["level1_binding", "level1_signature", "holder_id", "pool_id"] {
        let mut body = activation_body();
        body.as_object_mut().unwrap().remove(field);
        assert_eq!(refusal(&body), format!("activate returned no {field}"));
        for empty in [
            json!(null),
            json!(""),
            json!({}),
            json!([]),
            json!(false),
            json!(0),
        ] {
            let mut body = activation_body();
            body[field] = empty;
            assert_eq!(refusal(&body), format!("activate returned no {field}"));
        }
    }
    assert_eq!(
        refusal(&json!({"status": "redeemed"})),
        "activate returned no level1_binding, level1_signature, holder_id, pool_id"
    );
}

#[test]
fn an_activation_body_that_is_not_an_object_is_refused() {
    for raw in ["<html>bad gateway</html>", "[]", "null", "\"ok\"", ""] {
        assert_eq!(
            message_of(parse_activation_response(raw.as_bytes()).unwrap_err()),
            "activate returned no JSON object"
        );
    }
}

#[test]
fn an_activation_with_a_malformed_field_is_refused_naming_it() {
    let component = json!({"alg": "ML-DSA-65", "sig_b64": "c2ln"});
    let cases = [
        ("level1_binding", json!("a string")),
        ("level1_binding", json!(["a", "list"])),
        ("level1_binding", json!(7)),
        ("level1_signature", json!("c2ln")),
        ("level1_signature", json!(["c2ln"])),
        (
            "level1_signature",
            json!({"alg": "composite", "mode": "AND", "signatures": []}),
        ),
        (
            "level1_signature",
            json!({"alg": "composite", "mode": "AND", "signatures": ["c2ln"]}),
        ),
        (
            "level1_signature",
            json!({"mode": "AND", "signatures": [component]}),
        ),
        (
            "level1_signature",
            json!({"alg": "composite", "signatures": [component]}),
        ),
        (
            "level1_signature",
            json!({"alg": "composite", "mode": "AND"}),
        ),
        (
            "level1_signature",
            json!({"alg": "composite", "mode": "AND", "signatures": [{"alg": "ML-DSA-65"}]}),
        ),
        (
            "level1_signature",
            json!({"alg": "composite", "mode": "AND", "signatures": [{"sig_b64": "c2ln"}]}),
        ),
        (
            "level1_signature",
            json!({"alg": "composite", "mode": "AND", "signatures": [{"alg": "ML-DSA-65", "sig_b64": "c2ln", "low_s": "yes"}]}),
        ),
        (
            "level1_signature",
            json!({"alg": "composite", "mode": "AND", "signatures": [{"alg": "ML-DSA-65", "sig_b64": "c2ln", "encoding": 1}]}),
        ),
        ("holder_id", json!(7)),
        ("holder_id", json!(true)),
        ("holder_id", json!({"id": "h"})),
        ("pool_id", json!(["pool"])),
    ];
    for (field, value) in cases {
        let mut body = activation_body();
        body[field] = value.clone();
        assert_eq!(
            refusal(&body),
            format!("activate returned a malformed {field}"),
            "{field} = {value}"
        );
    }
    let mut body = activation_body();
    body["level1_binding"] = json!("x");
    body["level1_signature"] = json!("y");
    body["holder_id"] = json!(1);
    body["pool_id"] = json!(2);
    assert_eq!(
        refusal(&body),
        "activate returned a malformed level1_binding, level1_signature, holder_id, pool_id"
    );
}

#[test]
fn an_activation_with_an_unrecognized_status_is_refused() {
    for status in [
        json!(null),
        json!(""),
        json!("rejected"),
        json!("already_consumed"),
        json!("REDEEMED"),
        json!(1),
        json!(["redeemed"]),
    ] {
        let mut body = activation_body();
        body["status"] = status;
        assert_eq!(refusal(&body), "activate returned an unrecognized status");
    }
    let mut body = activation_body();
    body.as_object_mut().unwrap().remove("status");
    assert_eq!(refusal(&body), "activate returned an unrecognized status");
}

// --- proofs ------------------------------------------------------------------------

fn decode_proof(proof: &str) -> Value {
    serde_json::from_slice(&B64.decode(proof).unwrap()).unwrap()
}

fn assert_signed(proof: &Value, message: &str) {
    let pk = B64
        .decode(proof["disclosure"]["public_key_b64"].as_str().unwrap())
        .unwrap();
    let sig = B64
        .decode(proof["possession_b64"].as_str().unwrap())
        .unwrap();
    mldsa::verify_detached(&pk, &sig, message.as_bytes()).unwrap();
}

#[test]
fn there_are_no_proofs_before_activation() {
    let issuer = builder().build().unwrap();
    assert_eq!(
        issuer
            .issuer_auth_proof("GET", "http://n/v1/x", b"")
            .unwrap(),
        None
    );
    assert_eq!(issuer.read_proof("op-1").unwrap(), None);
}

#[test]
fn the_request_proof_signs_that_request_under_a_fresh_challenge() {
    let (issuer, _) = bound(builder());
    let url = "http://127.0.0.1:4041/v1/issue";
    let first = decode_proof(
        &issuer
            .issuer_auth_proof("POST", url, b"{}")
            .unwrap()
            .unwrap(),
    );
    let second = decode_proof(
        &issuer
            .issuer_auth_proof("POST", url, b"{}")
            .unwrap()
            .unwrap(),
    );
    let challenge = first["challenge"].as_str().unwrap();
    assert_ne!(challenge, second["challenge"].as_str().unwrap());
    let (ms, nonce) = challenge.split_once('.').unwrap();
    assert!(ms.parse::<u128>().is_ok());
    assert_eq!(B64.decode(nonce).unwrap().len(), 16);
    assert_eq!(
        first["signed_level1"],
        serde_json::to_value(issuer.binding().unwrap()).unwrap()
    );
    assert_signed(
        &first,
        &issuer_auth_message(challenge, "POST", url, b"{}").unwrap(),
    );
}

#[test]
fn a_read_signs_the_service_id_once_the_issuer_knows_it() {
    let (issuer, _) = bound(builder());
    let proof = decode_proof(&issuer.read_proof("node-op-1").unwrap().unwrap());
    let challenge = proof["challenge"].as_str().unwrap();
    assert_signed(&proof, &format!("certcrypt:read:2|{challenge}|node-op-1"));

    issuer.learn_upstream_id("node-op-1", "svc-op-1");
    issuer.learn_upstream_id("node-op-1", "svc-op-other");
    assert_eq!(
        issuer.upstream_id_for("node-op-1"),
        "svc-op-1",
        "the first id learned is kept"
    );
    let proof = decode_proof(&issuer.read_proof("node-op-1").unwrap().unwrap());
    let challenge = proof["challenge"].as_str().unwrap();
    assert_signed(&proof, &read_message(challenge, "svc-op-1"));
}

// --- prepare -------------------------------------------------------------------------

fn projected(
    prepared: &PreparedCommitment,
) -> &capacity_artifacts::capacity_evidence::ProjectedCommitment {
    &prepared.commitment.capacity_evidence.projected_commitment
}

#[test]
fn a_prepared_commitment_verifies_offline_and_pays_for_its_certificate() {
    let (issuer, domain) = bound(builder());
    let prepared = issuer
        .prepare(PrepareRequest::new(vec![text_subject()]))
        .unwrap();
    let evidence = &prepared.commitment.capacity_evidence;
    assert_eq!(
        verify_capacity_evidence(
            evidence,
            &domain.mldsa_pk,
            &domain.p256_pk(),
            Some(&evidence.evidence_digest_hex())
        ),
        CapacityVerdict::Verified
    );
    let certificate_digest = hex::encode(Sha3_256::digest(
        jcs_canonicalize_bytes(&prepared.base_certificate).unwrap(),
    ));
    assert_eq!(
        projected(&prepared).certificate_commitment_digest,
        certificate_digest
    );
    assert_eq!(
        prepared.authorization_id,
        format!("auth:{}", &issuer.keyset_root()[..32])
    );
    assert_eq!(prepared.leaf_index, 0);
    assert_eq!(prepared.commitment.operative.holder_id, "holder-1");
    assert_eq!(prepared.commitment.operative.pool_id, "pool-1");
    assert_eq!(projected(&prepared).consumed_quantity, "0");
    // Zero data: no stable identifier travels in the evidence.
    let json = serde_json::to_string(evidence).unwrap();
    assert!(!json.contains("holder-1") && !json.contains("pool-1"));
    assert_eq!(
        prepared.base_certificate["payload"]["system_id"],
        "certcrypt"
    );
    assert_eq!(prepared.base_certificate["payload"]["rules_version"], RULES);
}

#[test]
fn prepare_needs_a_binding() {
    let err = builder()
        .build()
        .unwrap()
        .prepare(PrepareRequest::new(vec![text_subject()]))
        .unwrap_err();
    assert!(matches!(err, IssuerError::NotActivated(_)));
}

/// The key-set root the test seed derives.
fn root() -> String {
    builder().build().unwrap().keyset_root().to_owned()
}

#[test]
fn prepare_checks_the_pool_then_the_holder_then_the_system_id() {
    let issuer = Issuer::builder(seed(), RULES, "", FINGERPRINT)
        .signed_level1(SystemDomain::new().sign(&root()))
        .build()
        .unwrap();
    let err = issuer.prepare(PrepareRequest::new(vec![])).unwrap_err();
    assert!(message_of(err).starts_with("no pool_id"));

    let issuer = Issuer::builder(seed(), RULES, "", FINGERPRINT)
        .pool_id("pool-1")
        .signed_level1(SystemDomain::new().sign(&root()))
        .build()
        .unwrap();
    let err = issuer.prepare(PrepareRequest::new(vec![])).unwrap_err();
    assert!(message_of(err).starts_with("no holder_id"));

    let issuer = Issuer::builder(seed(), RULES, "", FINGERPRINT)
        .pool_id("pool-1")
        .holder_id("holder-1")
        .signed_level1(SystemDomain::new().sign(&root()))
        .build()
        .unwrap();
    let err = issuer.prepare(PrepareRequest::new(vec![])).unwrap_err();
    assert!(message_of(err).contains("requires system_id"));
}

#[test]
fn prepare_refuses_no_subjects_and_unimplemented_profiles() {
    let (issuer, _) = bound(builder());
    let err = issuer.prepare(PrepareRequest::new(vec![])).unwrap_err();
    assert!(message_of(err).contains("non-empty subjects"));
    let err = issuer
        .prepare(PrepareRequest::new(vec![
            text_subject(),
            SubjectInput::material("subject.video/1", b"x".to_vec()),
        ]))
        .unwrap_err();
    let msg = message_of(err);
    assert!(msg.starts_with("subject[1] declares profile \"subject.video/1\""));
}

#[test]
fn declared_effective_units_given_are_used_as_given_and_absent_ones_are_summed() {
    let (issuer, _) = bound(builder());
    for given in ["0", ""] {
        let prepared = issuer
            .prepare(PrepareRequest::new(vec![text_subject()]).declared_effective_units(given))
            .unwrap();
        assert_eq!(projected(&prepared).declared_effective_units, given);
    }
    let prepared = issuer
        .prepare(PrepareRequest::new(vec![text_subject(), text_subject()]))
        .unwrap();
    assert_eq!(projected(&prepared).declared_effective_units, "2");
}

#[test]
fn effective_units_count_a_collection_by_its_cardinality() {
    let leaves = (0..3)
        .map(|i| CollectionLeafInput {
            profile: SUBJECT_TEXT.into(),
            data: format!("leaf {i}").into_bytes(),
        })
        .collect();
    assert_eq!(
        issuer::sum_effective_units(&[text_subject(), SubjectInput::leaves(leaves)]),
        "4"
    );
    let declared = |v: Value| {
        SubjectInput::material(
            SUBJECT_COLLECTION,
            json!({"declared_cardinality": v}).to_string().into_bytes(),
        )
    };
    assert_eq!(issuer::sum_effective_units(&[declared(json!("5"))]), "5");
    assert_eq!(issuer::sum_effective_units(&[declared(json!(5))]), "5");
    assert_eq!(issuer::sum_effective_units(&[declared(json!(0))]), "1");
    assert_eq!(issuer::sum_effective_units(&[declared(json!("x"))]), "1");
    assert_eq!(
        issuer::sum_effective_units(&[SubjectInput::material(SUBJECT_COLLECTION, b"{".to_vec())]),
        "1"
    );
    assert_eq!(
        issuer::sum_effective_units(&[SubjectInput::leaves(vec![])]),
        "1"
    );
}

#[test]
fn an_explicit_empty_issued_at_is_refused_not_replaced() {
    let (issuer, _) = bound(builder());
    assert!(issuer
        .prepare(PrepareRequest::new(vec![text_subject()]).issued_at(""))
        .is_err());
}

#[test]
fn an_explicit_issued_at_and_the_ttl_fix_expires_at() {
    let (issuer, _) = bound(builder().commitment_ttl_seconds(60));
    let prepared = issuer
        .prepare(PrepareRequest::new(vec![text_subject()]).issued_at("2026-08-16T12:00:00Z"))
        .unwrap();
    let pc = projected(&prepared);
    assert_eq!(
        (pc.issued_at.as_str(), pc.expires_at.as_str()),
        ("2026-08-16T12:00:00Z", "2026-08-16T12:01:00Z")
    );
    assert_eq!(
        prepared.base_certificate["payload"]["anchor"]["issued_at"],
        "2026-08-16T12:00:00Z"
    );
}

#[test]
fn the_rules_domain_ttl_is_the_default() {
    let (issuer, _) = bound(builder());
    let prepared = issuer
        .prepare(PrepareRequest::new(vec![text_subject()]).issued_at("2026-08-16T12:00:00Z"))
        .unwrap();
    assert_eq!(projected(&prepared).expires_at, "2026-09-15T12:00:00Z");
}

#[test]
fn unlinkable_prepared_commitments_never_repeat_a_leaf() {
    let (issuer, domain) = bound(
        builder()
            .mode(IssuerMode::Unlinkable)
            .tree_size(4)
            .leaf_store(Arc::new(InMemoryLeafStore::new())),
    );
    let mut leaves = HashSet::new();
    for _ in 0..4 {
        let prepared = issuer
            .prepare(PrepareRequest::new(vec![text_subject()]))
            .unwrap();
        assert!(leaves.insert(prepared.leaf_index));
        let evidence = &prepared.commitment.capacity_evidence;
        assert_eq!(
            evidence.operation_key.leaf_index as u64,
            prepared.leaf_index
        );
        assert_eq!(
            verify_capacity_evidence(evidence, &domain.mldsa_pk, &domain.p256_pk(), None),
            CapacityVerdict::Verified
        );
    }
    // Every leaf is spent: the next one is refused, never reused.
    let err = issuer
        .prepare(PrepareRequest::new(vec![text_subject()]))
        .unwrap_err();
    assert!(message_of(err).contains("every leaf is spent"));
}

#[test]
fn collections_built_at_issuance_are_kept_and_travel_in_the_certificate() {
    let (issuer, _) = bound(builder());
    let leaves = (0..3)
        .map(|i| CollectionLeafInput {
            profile: SUBJECT_TEXT.into(),
            data: format!("leaf {i}").into_bytes(),
        })
        .collect();
    let prepared = issuer
        .prepare(PrepareRequest::new(vec![
            text_subject(),
            SubjectInput::leaves(leaves),
        ]))
        .unwrap();
    assert_eq!(prepared.collections.len(), 1);
    assert_eq!(prepared.collections[0].subject_index, 1);
    assert_eq!(prepared.collections[0].leaf_hashes.len(), 3);
    assert_eq!(projected(&prepared).declared_effective_units, "4");
}

// --- submission ------------------------------------------------------------------------

#[test]
fn a_submission_set_is_one_to_sixty_four_members_under_one_authorization() {
    let (issuer, _) = bound(builder());
    let one = issuer
        .prepare(PrepareRequest::new(vec![text_subject()]))
        .unwrap();
    assert!(message_of(Issuer::check_submission(&[]).unwrap_err()).contains("non-empty"));
    Issuer::check_submission(&vec![one.clone(); MAX_SUBMISSION_SET_MEMBERS]).unwrap();
    assert!(matches!(
        Issuer::check_submission(&vec![one.clone(); MAX_SUBMISSION_SET_MEMBERS + 1]),
        Err(IssuerError::Evidence(_))
    ));
    let mut alien = one.clone();
    alien.authorization_id = "auth:other".into();
    let err = Issuer::check_submission(&[one, alien]).unwrap_err();
    assert!(message_of(err).starts_with("prepared[1] carries authorization_id \"auth:other\""));
}

fn response(value: Value) -> IssueResponse {
    serde_json::from_value(value).unwrap()
}

#[test]
fn handles_follow_the_input_order_by_commitment_index() {
    let (issuer, _) = bound(builder());
    let prepared: Vec<_> = (0..2)
        .map(|_| {
            issuer
                .prepare(PrepareRequest::new(vec![text_subject()]))
                .unwrap()
        })
        .collect();
    let answer = response(json!({
        "request_id": "r-1",
        "results": [
            {"operation_id": "op-b", "commitment_index": 1, "state": {"state": "accepted", "upstream_operation_id": "svc-b"}},
            {"operation_id": "op-a", "commitment_index": 0, "state": {"state": "accepted_for_retry"}},
        ],
    }));
    let handles = issuer.handles_from_response(&prepared, &answer).unwrap();
    assert_eq!(handles[0].operation_id, "op-a");
    assert_eq!(handles[0].commitment_index, 0);
    assert_eq!(handles[0].upstream_operation_id, None);
    assert_eq!(handles[1].operation_id, "op-b");
    assert_eq!(handles[1].upstream_operation_id.as_deref(), Some("svc-b"));
    assert_eq!(issuer.upstream_id_for("op-b"), "svc-b");
    for (handle, item) in handles.iter().zip(&prepared) {
        assert_eq!(
            handle.independence_ref,
            item.commitment.capacity_evidence.evidence_digest_hex()
        );
        assert_eq!(handle.base_certificate, item.base_certificate);
    }
    assert_eq!(answer.results[0].state(), OperationState::Accepted);
    assert!(!OperationState::AcceptedForRetry.is_terminal());
    assert!(OperationState::Expired.is_terminal());
}

#[test]
fn a_whole_request_failure_is_reported_with_its_reason() {
    let (issuer, _) = bound(builder());
    let prepared = vec![issuer
        .prepare(PrepareRequest::new(vec![text_subject()]))
        .unwrap()];
    let err = issuer
        .handles_from_response(
            &prepared,
            &response(json!({"request_id": "r", "results": [], "state": {"state": "submission_failed", "error": "upstream unavailable"}})),
        )
        .unwrap_err();
    assert_eq!(
        message_of(err),
        "submit failed: submission_failed — upstream unavailable"
    );
    let err = issuer
        .handles_from_response(&prepared, &response(json!({"request_id": "r"})))
        .unwrap_err();
    assert_eq!(
        message_of(err),
        "submit: node returned no operation_id for prepared[0] (results had 0 entries and no top-level state)"
    );
}

#[test]
fn a_handle_round_trips_and_a_stored_one_registers_its_service_id() {
    let (issuer, _) = bound(builder());
    let prepared = vec![issuer
        .prepare(PrepareRequest::new(vec![text_subject()]))
        .unwrap()];
    let handles = issuer
        .handles_from_response(
            &prepared,
            &response(json!({"request_id": "r", "results": [{"operation_id": "op-1", "commitment_index": 0, "state": {"state": "accepted", "upstream_operation_id": "svc-1"}}]})),
        )
        .unwrap();
    let stored = serde_json::to_value(&handles[0]).unwrap();
    for key in [
        "operation_id",
        "upstream_operation_id",
        "independence_ref",
        "commitment_index",
        "capacity_evidence",
        "base_certificate",
    ] {
        assert!(stored.get(key).is_some(), "{key}");
    }
    let restored: EmissionHandle = serde_json::from_value(stored).unwrap();
    assert_eq!(restored, handles[0]);

    let (fresh, _) = bound(builder());
    assert_eq!(fresh.upstream_id_for("op-1"), "op-1");
    fresh.register_handle(&restored);
    assert_eq!(fresh.upstream_id_for("op-1"), "svc-1");
}

// --- recovery ----------------------------------------------------------------------------

fn fragment(index: Option<u64>) -> RecoveryFragment {
    let (issuer, _) = bound(builder());
    let prepared = issuer
        .prepare(PrepareRequest::new(vec![text_subject()]))
        .unwrap();
    RecoveryFragment {
        operation_id: "op-1".into(),
        independence_ref: prepared.commitment.capacity_evidence.evidence_digest_hex(),
        commitment_index: index,
        capacity_evidence: prepared.commitment.capacity_evidence,
    }
}

#[test]
fn recovery_joins_the_two_halves_and_zero_is_a_real_position() {
    let handle = EmissionHandle::from_recovery(
        fragment(Some(0)),
        json!({"certificate": true}),
        vec![],
        Some("svc-1".into()),
    )
    .unwrap();
    assert_eq!(handle.commitment_index, 0);
    assert_eq!(handle.base_certificate, json!({"certificate": true}));
    assert_eq!(handle.upstream_operation_id.as_deref(), Some("svc-1"));
}

#[test]
fn a_partial_fragment_is_refused_rather_than_given_a_placeholder_index() {
    let err = EmissionHandle::from_recovery(fragment(None), json!({}), vec![], None).unwrap_err();
    let msg = message_of(err);
    assert!(msg.contains("partial fragment"));
    assert!(msg.contains("Poll until it settles"));
    let parsed: RecoveryFragment = serde_json::from_value(json!({
        "operation_id": "op-1",
        "independence_ref": "ab",
        "commitment_index": null,
        "capacity_evidence": serde_json::to_value(fragment(Some(1)).capacity_evidence).unwrap(),
    }))
    .unwrap();
    assert_eq!(parsed.commitment_index, None);
}

// --- settlement preferences -------------------------------------------------------------------

#[test]
fn settlement_preferences_travel_snake_cased() {
    let prefs = SettlementPreferences::new("close_6h").with_fallback(FallbackPolicy::SlowerAllowed);
    assert_eq!(
        serde_json::to_value(&prefs).unwrap(),
        json!({"window_profile": "close_6h", "fallback_policy": "slower_allowed"})
    );
    assert_eq!(
        serde_json::to_value(SettlementPreferences::new("close_3min")).unwrap(),
        json!({"window_profile": "close_3min", "fallback_policy": "reject"})
    );
}

#[test]
fn portable_issuance_vectors() {
    let data: Value = serde_json::from_str(include_str!("issuance.json")).unwrap();
    let handle = certcrypt::import_emission_handle(data["handle"].clone()).unwrap();
    assert_eq!(
        certcrypt::export_emission_handle(&handle).unwrap(),
        data["handle"]
    );
    let mut extended = data["handle"].clone();
    extended["collections"][0]["extension"] = Value::Bool(true);
    assert_eq!(
        certcrypt::import_emission_handle(extended.clone()).unwrap(),
        handle
    );
    extended["upstream_operation_id"] = Value::Null;
    assert!(matches!(
        certcrypt::import_emission_handle(extended),
        Err(certcrypt::HandleError::Invalid)
    ));
    let mut invalid = handle.clone();
    invalid.operation_id.clear();
    assert!(matches!(
        certcrypt::export_emission_handle(&invalid),
        Err(certcrypt::HandleError::Invalid)
    ));
    for key in ["valid_instants", "invalid_instants"] {
        for t in data[key].as_array().unwrap() {
            assert_eq!(
                certcrypt::compute_expires_at(t.as_str().unwrap(), 60).is_ok(),
                key == "valid_instants"
            );
        }
    }
    let (issuer, _) = bound(builder());
    let key = issuer.issuer_key();
    let imported =
        certcrypt::IssuerKey::from_components("test", key.p256().clone(), key.mldsa_secret())
            .unwrap();
    assert_eq!(key.pub_p256_b64, imported.pub_p256_b64);
    assert_eq!(key.pub_mldsa_b64, imported.pub_mldsa_b64);
    assert!(certcrypt::IssuerKey::from_components("test", key.p256().clone(), &[0; 31]).is_err());
    let items = [
        issuer
            .prepare(PrepareRequest::new(vec![text_subject()]))
            .unwrap(),
        issuer
            .prepare(PrepareRequest::new(vec![text_subject()]))
            .unwrap(),
    ];
    for indices in data["invalid_pairs"].as_array().unwrap() {
        let results: Vec<_> = indices
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                let mut r = serde_json::json!({"operation_id":"op"});
                if !i.is_null() {
                    r["commitment_index"] = i.clone();
                }
                r
            })
            .collect();
        let response = serde_json::from_value(serde_json::json!({"results":results}));
        if indices.as_array().unwrap().iter().any(Value::is_null) {
            assert!(response.is_err());
        } else {
            assert!(issuer
                .handles_from_response(&items, &response.unwrap())
                .is_err());
        }
    }
}

#[test]
fn explicit_mint_uses_the_allocated_leaf() {
    let (issuer, _) = bound(builder());
    let binding = issuer.binding().unwrap();
    let subjects = [text_subject()];
    let params = |leaf| {
        certcrypt::MintParams::new(
            &subjects,
            issuer.issuer_key(),
            issuer.key_set(),
            &binding,
            certcrypt::StableIdentifiers {
                holder_id: issuer.holder_id().unwrap(),
                pool_id: issuer.pool_id().unwrap(),
                authorization_id: "auth-1".into(),
            },
            issuer.system_id(),
            issuer.rules_version(),
            "2026-08-16T12:00:00Z",
            "2026-08-16T12:01:00Z",
            leaf,
            &[7; 32],
        )
        .unwrap()
    };
    assert!(certcrypt::mint_verifiable_certificate(params(u64::MAX)).is_err());
    let mut inputs = params(0);
    inputs.system_root_fingerprint = Some("ab".repeat(32));
    let prepared = certcrypt::mint_verifiable_certificate(inputs).unwrap();
    assert_eq!(prepared.leaf_index, 0u64);
}
