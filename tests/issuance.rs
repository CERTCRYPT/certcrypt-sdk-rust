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

//! `Certcrypt` end to end against a scripted node.

mod support;

use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use capacity_artifacts::Level1AuthorizationBinding;
use capacity_verify::{composite, ecdsa_p256, mldsa};
use certcrypt::capacity_evidence::SignedLevel1;
use certcrypt::client::{VerificationContext, WaitOptions, WaitStrategy};
use certcrypt::{
    BindingStore, BindingStoreEntry, Certcrypt, EmissionResolution, Issuer, IssuerBuilder,
    MasterSeed, OperationState, PrepareRequest, ResolveOptions, StoreError, SubjectInput,
    SUBJECT_TEXT,
};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use support::{FakeNode, Reply};

const RULES: &str = "rules/conformance";
const FINGERPRINT: &str = "abababababababababababababababababababababababababababababababab";

fn level1(root: &str) -> SignedLevel1 {
    let (_, mldsa_sk) = mldsa::keypair_from_seed(&[0x44u8; 32]).unwrap();
    let p256 = ecdsa_p256::signing_key_from_seed(&[0x33u8; 32]);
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
    SignedLevel1 {
        level1_signature: composite::composite_sign_p256(&digest, &p256, &mldsa_sk).unwrap(),
        level1_binding: binding,
    }
}

fn builder() -> IssuerBuilder {
    Issuer::builder(
        MasterSeed::from_bytes(&[7u8; 32]).unwrap(),
        RULES,
        "certcrypt",
        FINGERPRINT,
    )
    .integration_key("ik-1")
}

/// What the scripted node answers to reads, set per test.
#[derive(Clone)]
struct Script {
    operation: Reply,
    by_commitment: Reply,
}

fn ready_with_proof(evidence_digest: &str) -> (String, String) {
    let ids = vec![evidence_digest.to_owned(), format!("{:064x}", 1)];
    (
        B64.encode(json!({"consumed_commitment_ids": ids}).to_string()),
        B64.encode(json!({"settlement": "material"}).to_string()),
    )
}

/// A node that activates for whatever root it is shown and accepts every
/// submission as `op-1` at index 1.
fn node(script: Arc<Mutex<Script>>) -> Arc<FakeNode> {
    FakeNode::routed(move |request| {
        let path = request.url.trim_start_matches("http://node.test");
        if path == "/v1/activate" {
            let body: Value = serde_json::from_slice(request.body.as_deref().unwrap()).unwrap();
            let signed = level1(body["holder_key_set_root"].as_str().unwrap());
            return Reply::json(
                200,
                json!({
                    "level1_binding": signed.level1_binding,
                    "level1_signature": signed.level1_signature,
                    "holder_id": "holder-1",
                    "pool_id": "pool-learned",
                    "status": "redeemed",
                }),
            );
        }
        if path == "/v1/issue" {
            return Reply::json(
                200,
                json!({"request_id": "$REQUEST_ID", "submission_set_id": "S", "results": [
                    {"operation_id": "op-1", "commitment_index": 0,
                     "state": {"state": "accepted", "upstream_operation_id": "svc-1"}}]}),
            );
        }
        if path.starts_with("/v1/operations/") {
            return script.lock().unwrap().operation.clone();
        }
        if path.starts_with("/v1/emissions/by-commitment/") {
            return script.lock().unwrap().by_commitment.clone();
        }
        if path.starts_with("/v1/emissions/unresolved") {
            return Reply::json(200, json!({"emissions": [], "truncated": false}));
        }
        Reply::text(404, "")
    })
}

fn paths(node: &FakeNode) -> Vec<String> {
    (0..node.calls())
        .map(|i| {
            let r = node.request(i);
            format!(
                "{} {}",
                r.method,
                r.url.trim_start_matches("http://node.test")
            )
        })
        .collect()
}

fn setup(builder: IssuerBuilder) -> (Certcrypt, Arc<FakeNode>, Arc<Mutex<Script>>) {
    let script = Arc::new(Mutex::new(Script {
        operation: Reply::json(
            200,
            json!({"operation_id": "op-1", "state": {"state": "processing"}}),
        ),
        by_commitment: Reply::text(404, ""),
    }));
    // The clock reads 2026-08-16T12:00:00Z.
    let node = node(script.clone()).at(1_786_881_600_000.0);
    let certcrypt = Certcrypt::with_client(builder.build().unwrap(), node.client());
    (certcrypt, node, script)
}

fn subject() -> SubjectInput {
    SubjectInput::material(SUBJECT_TEXT, b"Invoice 2026-0042\n".to_vec())
}

#[tokio::test]
async fn issue_activates_once_then_signs_every_request() {
    let (certcrypt, node, _) = setup(builder());
    let first = certcrypt
        .issue(PrepareRequest::new(vec![subject()]), None)
        .await
        .unwrap();
    certcrypt
        .issue(PrepareRequest::new(vec![subject()]), None)
        .await
        .unwrap();
    assert_eq!(
        paths(&node),
        vec!["POST /v1/activate", "POST /v1/issue", "POST /v1/issue"]
    );
    assert!(
        node.header(0, "x-certcrypt-issuer-auth").is_none(),
        "nothing to present before activation"
    );
    assert!(node.header(1, "x-certcrypt-issuer-auth").is_some());
    // The pool learned at activation reaches the commitment.
    assert_eq!(first.commitment.operative.pool_id, "pool-learned");
    assert_eq!(first.handle.operation_id, "op-1");
    assert_eq!(first.handle.commitment_index, 0);
    assert_eq!(first.handle.upstream_operation_id.as_deref(), Some("svc-1"));
    assert_eq!(
        first.handle.independence_ref,
        first.commitment.capacity_evidence.evidence_digest_hex()
    );
}

#[tokio::test]
async fn activate_alone_issues_nothing_and_is_idempotent() {
    let (certcrypt, node, _) = setup(builder());
    certcrypt.activate().await.unwrap();
    certcrypt.activate().await.unwrap();
    assert_eq!(paths(&node), vec!["POST /v1/activate"]);
}

#[derive(Default)]
struct Store(Mutex<Option<BindingStoreEntry>>);

impl BindingStore for Store {
    fn load(&self) -> Result<Option<BindingStoreEntry>, StoreError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn save(&self, entry: &BindingStoreEntry) -> Result<(), StoreError> {
        *self.0.lock().unwrap() = Some(entry.clone());
        Ok(())
    }
}

#[tokio::test]
async fn a_warm_binding_store_skips_activation_in_a_new_process() {
    let store = Arc::new(Store::default());
    let (warm, _, _) = setup(builder().binding_store(store.clone()));
    warm.activate().await.unwrap();
    let (cold, node, _) = setup(builder().binding_store(store));
    cold.issue(PrepareRequest::new(vec![subject()]), None)
        .await
        .unwrap();
    assert_eq!(paths(&node), vec!["POST /v1/issue"]);
}

#[tokio::test]
async fn a_settled_emission_resolves_to_a_package_reading_the_service_id() {
    let (certcrypt, node, script) = setup(builder());
    let issued = certcrypt
        .issue(PrepareRequest::new(vec![subject()]), None)
        .await
        .unwrap();
    let (proof, material) = ready_with_proof(&issued.handle.independence_ref);
    script.lock().unwrap().operation = Reply::json(
        200,
        json!({"operation_id": "op-1", "state": {"state": "independent_ready"},
               "independence_proof": proof, "settlement_material": material}),
    );
    let resolution = certcrypt
        .resolve_emission(&issued.handle, ResolveOptions::default())
        .await
        .unwrap();
    let EmissionResolution::Independent {
        verification_package,
        independence_ref,
        ..
    } = resolution
    else {
        panic!("expected Independent, got {resolution:?}");
    };
    assert_eq!(independence_ref, issued.handle.independence_ref);
    assert_eq!(
        verification_package["base_certificate"],
        issued.handle.base_certificate
    );
    assert_eq!(
        verification_package["capacity_evidence"],
        serde_json::to_value(&issued.handle.capacity_evidence).unwrap()
    );
    assert_eq!(
        verification_package["verification_context"],
        json!({"rules_version": RULES, "system_id": "certcrypt"})
    );
    assert_eq!(
        verification_package["commitment_inclusion_proof"]["commitment_id"],
        issued.handle.independence_ref
    );
    // The read proof signs the service's id, which the node reported at submit.
    let read = node.header(2, "x-certcrypt-issuer-read").unwrap();
    let read: Value = serde_json::from_slice(&B64.decode(read).unwrap()).unwrap();
    let challenge = read["challenge"].as_str().unwrap();
    let pk = B64
        .decode(read["disclosure"]["public_key_b64"].as_str().unwrap())
        .unwrap();
    let sig = B64
        .decode(read["possession_b64"].as_str().unwrap())
        .unwrap();
    mldsa::verify_detached(
        &pk,
        &sig,
        format!("certcrypt:read:2|{challenge}|svc-1").as_bytes(),
    )
    .unwrap();
}

#[tokio::test]
async fn a_final_resolution_drops_the_upstream_id_a_pending_one_keeps_it() {
    let (certcrypt, _, script) = setup(builder());
    let issued = certcrypt
        .issue(PrepareRequest::new(vec![subject()]), None)
        .await
        .unwrap();
    script.lock().unwrap().operation = Reply::json(
        200,
        json!({"operation_id": "op-1", "state": {"state": "accepted"}}),
    );
    let pending = certcrypt
        .resolve_emission(&issued.handle, ResolveOptions::default())
        .await
        .unwrap();
    assert!(matches!(pending, EmissionResolution::Pending { .. }));
    assert_eq!(
        certcrypt.issuer().upstream_id_for("op-1"),
        "svc-1",
        "a pending emission is read again"
    );

    let (proof, material) = ready_with_proof(&issued.handle.independence_ref);
    script.lock().unwrap().operation = Reply::json(
        200,
        json!({"operation_id": "op-1", "state": {"state": "independent_ready"},
               "independence_proof": proof, "settlement_material": material}),
    );
    let settled = certcrypt
        .resolve_emission(&issued.handle, ResolveOptions::default())
        .await
        .unwrap();
    assert!(matches!(settled, EmissionResolution::Independent { .. }));
    assert_eq!(certcrypt.issuer().upstream_id_for("op-1"), "op-1");
}

#[tokio::test]
async fn an_explicit_verification_context_wins() {
    let (certcrypt, _, script) = setup(builder());
    let issued = certcrypt
        .issue(PrepareRequest::new(vec![subject()]), None)
        .await
        .unwrap();
    let (proof, material) = ready_with_proof(&issued.handle.independence_ref);
    script.lock().unwrap().operation = Reply::json(
        200,
        json!({"operation_id": "op-1", "status": "independent_ready",
               "independence_proof": proof, "settlement_material": material}),
    );
    let resolution = certcrypt
        .resolve_emission(
            &issued.handle,
            ResolveOptions {
                verification_context: Some(VerificationContext {
                    rules_version: "rules/2026-01".into(),
                    system_id: "other".into(),
                }),
                wait: None,
            },
        )
        .await
        .unwrap();
    let EmissionResolution::Independent {
        verification_package,
        ..
    } = resolution
    else {
        panic!("expected Independent");
    };
    assert_eq!(
        verification_package["verification_context"]["system_id"],
        "other"
    );
}

#[tokio::test]
async fn a_node_that_forgot_the_operation_is_bypassed_by_the_evidence_digest() {
    let (certcrypt, node, script) = setup(builder());
    let issued = certcrypt
        .issue(PrepareRequest::new(vec![subject()]), None)
        .await
        .unwrap();
    let (proof, material) = ready_with_proof(&issued.handle.independence_ref);
    {
        let mut s = script.lock().unwrap();
        s.operation = Reply::text(404, "");
        s.by_commitment = Reply::json(
            200,
            json!({"operation_id": "svc-1", "status": "independent_ready",
                   "independence_proof": proof, "settlement_material": material}),
        );
    }
    let resolution = certcrypt
        .resolve_emission(&issued.handle, ResolveOptions::default())
        .await
        .unwrap();
    assert!(matches!(resolution, EmissionResolution::Independent { .. }));
    assert_eq!(
        paths(&node).last().unwrap(),
        &format!(
            "GET /v1/emissions/by-commitment/{}",
            issued.handle.independence_ref
        )
    );

    script.lock().unwrap().by_commitment = Reply::json(
        200,
        json!({"operation_id": "svc-1", "status": "insufficient_capacity"}),
    );
    assert_eq!(
        certcrypt
            .resolve_emission(&issued.handle, ResolveOptions::default())
            .await
            .unwrap(),
        EmissionResolution::Rejected {
            node_state: OperationState::InsufficientCapacity
        }
    );
}

#[tokio::test]
async fn terminal_states_resolve_as_rejected_or_expired_and_the_rest_as_pending() {
    let (certcrypt, _, script) = setup(builder());
    let issued = certcrypt
        .issue(PrepareRequest::new(vec![subject()]), None)
        .await
        .unwrap();
    for (body, expected) in [
        (
            json!({"operation_id": "op-1", "state": {"state": "rejected"}}),
            EmissionResolution::Rejected {
                node_state: OperationState::Rejected,
            },
        ),
        (
            json!({"operation_id": "op-1", "state": {"state": "replay_detected"}}),
            EmissionResolution::Rejected {
                node_state: OperationState::ReplayDetected,
            },
        ),
        (
            json!({"operation_id": "op-1", "status": "expired", "reason_code": "commitment_window_expired"}),
            EmissionResolution::Expired {
                node_state: OperationState::Expired,
                reason_code: "commitment_window_expired".into(),
            },
        ),
        (
            json!({"operation_id": "op-1", "state": {"state": "expired"}}),
            EmissionResolution::Expired {
                node_state: OperationState::Expired,
                reason_code: "expired".into(),
            },
        ),
    ] {
        script.lock().unwrap().operation = Reply::json(200, body);
        assert_eq!(
            certcrypt
                .resolve_emission(&issued.handle, ResolveOptions::default())
                .await
                .unwrap(),
            expected
        );
    }

    script.lock().unwrap().operation = Reply::json(
        200,
        json!({"operation_id": "op-1", "status": "processing",
               "settlement_window": {"window_profile": "close_3min", "window_profile_version": "1",
                                     "target_close_by": "2020-01-01T00:00:00Z"}}),
    );
    let pending = certcrypt
        .resolve_emission(&issued.handle, ResolveOptions::default())
        .await
        .unwrap();
    let EmissionResolution::Pending {
        node_state,
        settlement_window,
        past_estimate,
    } = pending
    else {
        panic!("expected Pending");
    };
    assert_eq!(node_state, OperationState::Processing);
    assert_eq!(settlement_window.unwrap().window_profile, "close_3min");
    assert!(past_estimate);
}

#[tokio::test]
async fn a_wait_that_ends_without_a_terminal_state_resolves_as_pending() {
    let (certcrypt, _, _) = setup(builder());
    let issued = certcrypt
        .issue(PrepareRequest::new(vec![subject()]), None)
        .await
        .unwrap();
    let resolution = certcrypt
        .resolve_emission(
            &issued.handle,
            ResolveOptions {
                verification_context: None,
                wait: Some(WaitOptions {
                    strategy: Some(WaitStrategy::Fixed),
                    max_attempts: Some(3),
                    interval_ms: Some(10),
                    ..Default::default()
                }),
            },
        )
        .await
        .unwrap();
    assert!(matches!(resolution, EmissionResolution::Pending { .. }));
}

#[tokio::test]
async fn listing_unresolved_emissions_activates_first_so_the_read_is_signed() {
    let (certcrypt, node, _) = setup(builder());
    let list = certcrypt
        .list_unresolved_emissions("2026-08-16T12:00:00Z", None)
        .await
        .unwrap();
    assert!(list.emissions.is_empty());
    assert_eq!(paths(&node)[0], "POST /v1/activate");
    assert!(node.header(1, "x-certcrypt-issuer-read").is_some());
}

#[tokio::test]
async fn a_handle_restored_from_storage_resolves_in_a_new_process() {
    let (first, _, _) = setup(builder());
    let issued = first
        .issue(PrepareRequest::new(vec![subject()]), None)
        .await
        .unwrap();
    let stored = serde_json::to_string(&issued.handle).unwrap();

    let (second, node, script) = setup(builder());
    let (proof, material) = ready_with_proof(&issued.handle.independence_ref);
    script.lock().unwrap().operation = Reply::json(
        200,
        json!({"operation_id": "op-1", "state": {"state": "independent_ready"},
               "independence_proof": proof, "settlement_material": material}),
    );
    let handle = serde_json::from_str(&stored).unwrap();
    let resolution = second
        .resolve_emission(&handle, ResolveOptions::default())
        .await
        .unwrap();
    assert!(matches!(resolution, EmissionResolution::Independent { .. }));
    // Its service id was registered before the first read.
    let read = node.header(1, "x-certcrypt-issuer-read").unwrap();
    let read: Value = serde_json::from_slice(&B64.decode(read).unwrap()).unwrap();
    let challenge = read["challenge"].as_str().unwrap();
    let pk = B64
        .decode(read["disclosure"]["public_key_b64"].as_str().unwrap())
        .unwrap();
    let sig = B64
        .decode(read["possession_b64"].as_str().unwrap())
        .unwrap();
    mldsa::verify_detached(
        &pk,
        &sig,
        format!("certcrypt:read:2|{challenge}|svc-1").as_bytes(),
    )
    .unwrap();
}
