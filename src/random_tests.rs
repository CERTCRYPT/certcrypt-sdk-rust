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

//! With the random source unavailable, nothing that needs it is produced,
//! reserved or sent.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::json;

use crate::ai_decision::AiDecisionError;
use crate::client::{
    BoxFuture, Clock, HttpRequest, HttpResponse, SystemClock, Transport, TransportError,
};
use crate::keys::KeyError;
use crate::random::{fault, RandomnessError};
use crate::retry::RetryPolicy;
use crate::stores::{LeafStore, StoreError};
use crate::wire::FallbackPolicy;
use crate::wire::{ActivationResult, ActivationStatus};
use crate::*;

fn is_randomness(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cause = Some(err);
    while let Some(e) = cause {
        if e.is::<RandomnessError>() {
            return true;
        }
        cause = e.source();
    }
    false
}

/// Counts the leaves it hands out.
#[derive(Default)]
struct CountingLeafStore {
    next: AtomicU64,
}

impl LeafStore for CountingLeafStore {
    fn next_leaf(&self) -> Result<u64, StoreError> {
        Ok(self.next.fetch_add(1, Ordering::SeqCst))
    }
}

/// Answers every request with 200 and counts them.
#[derive(Default)]
struct CountingNode {
    sent: AtomicUsize,
}

impl Transport for CountingNode {
    fn send(&self, _: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, TransportError>> {
        self.sent.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(HttpResponse {
                status: 200,
                body: "{}".into(),
                headers: vec![],
            })
        })
    }
}

impl Clock for CountingNode {
    fn now_ms(&self) -> f64 {
        0.0
    }

    fn sleep(&self, _: u64) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn random(&self) -> f64 {
        0.0
    }
}

fn issuer(leaves: Arc<CountingLeafStore>) -> Issuer {
    let seed = MasterSeed::from_bytes(&[7u8; 32]).unwrap();
    let issuer = Issuer::builder(seed, "rules/conformance", "certcrypt", "ab".repeat(32))
        .mode(IssuerMode::Unlinkable)
        .tree_size(4)
        .leaf_store(leaves)
        .build()
        .unwrap();
    let signed_level1 = serde_json::from_value(json!({
        "level1_binding": {
            "system_id": "certcrypt", "rules_version": "rules/conformance",
            "system_root_fingerprint": "ab".repeat(32),
            "authorized_role": "capacity_commitment_holder",
            "authorization_issuer_kid": "kid-1", "valid_from": "2026-01-01T00:00:00Z",
            "valid_until": "2100-01-01T00:00:00Z", "holder_key_set_root": issuer.keyset_root(),
        },
        "level1_signature": {"alg": "composite", "mode": "AND",
                             "signatures": [{"alg": "ML-DSA-65", "sig_b64": "AA=="}]},
    }))
    .unwrap();
    issuer.adopt_activation(ActivationResult {
        signed_level1,
        holder_id: "holder-1".into(),
        pool_id: "pool-1".into(),
        status: ActivationStatus::Redeemed,
    });
    issuer
}

fn text() -> SubjectInput {
    SubjectInput::material("subject.text/1", b"hello".to_vec())
}

#[test]
fn nonces_and_request_ids_are_refused_not_substituted() {
    let _down = fault::unavailable();
    assert!(generate_nonce_hex().is_err());
    assert!(client::new_request_id().is_err());
    assert!(matches!(
        generate_issuer_key("issuer:dev"),
        Err(KeyError::Randomness(_))
    ));
}

#[test]
fn the_source_is_read_again_once_it_is_back() {
    {
        let _down = fault::unavailable();
        assert!(generate_nonce_hex().is_err());
    }
    assert_eq!(generate_nonce_hex().unwrap().len(), 64);
    assert_eq!(client::new_request_id().unwrap().len(), 26);
}

#[test]
fn ai_decision_parts_without_a_nonce_are_refused() {
    let part = AiDecisionMaterialInput {
        id: "p1".into(),
        role: "prompt".into(),
        media_type: "text/plain".into(),
        profile: "subject.text/1".into(),
        material: b"hi".to_vec(),
        material_nonce_hex: None,
    };
    let _down = fault::unavailable();
    assert!(matches!(
        build_ai_decision_part(&part),
        Err(AiDecisionError::Randomness(_))
    ));
}

#[test]
fn explicit_mint_parameters_need_a_fresh_nonce() {
    let issuer = issuer(Arc::default());
    let binding = issuer.binding().unwrap();
    let subjects = [text()];
    let _down = fault::unavailable();
    let params = MintParams::new(
        &subjects,
        issuer.issuer_key(),
        issuer.key_set(),
        &binding,
        StableIdentifiers {
            holder_id: "holder-1".into(),
            pool_id: "pool-1".into(),
            authorization_id: "auth-1".into(),
        },
        "certcrypt",
        "rules/conformance",
        "2026-08-16T12:00:00Z",
        "2026-08-16T12:01:00Z",
        0,
        &[7; 32],
    );
    assert!(params.is_err());
}

#[test]
fn a_failed_prepare_reserves_no_leaf() {
    let leaves = Arc::new(CountingLeafStore::default());
    let issuer = issuer(leaves.clone());
    {
        let _down = fault::unavailable();
        let err = issuer
            .prepare(PrepareRequest::new(vec![text()]))
            .unwrap_err();
        assert!(matches!(err, IssuerError::Randomness(_)));
        assert_eq!(leaves.next.load(Ordering::SeqCst), 0, "no leaf spent");
    }
    let prepared = issuer.prepare(PrepareRequest::new(vec![text()])).unwrap();
    assert_eq!(prepared.leaf_index, 0);
}

#[test]
fn proofs_need_a_fresh_challenge() {
    let issuer = issuer(Arc::default());
    let _down = fault::unavailable();
    assert!(matches!(
        issuer.issuer_auth_proof("POST", "http://node.test/v1/issue", b"{}"),
        Err(IssuerError::Randomness(_))
    ));
    assert!(matches!(
        issuer.read_proof("op-1"),
        Err(IssuerError::Randomness(_))
    ));
}

#[tokio::test]
async fn nothing_is_sent_without_a_request_id_or_a_challenge() {
    let issuer = Arc::new(issuer(Arc::default()));
    let commitment = issuer
        .prepare(PrepareRequest::new(vec![text()]))
        .unwrap()
        .commitment;
    let node = Arc::new(CountingNode::default());
    let unsigned = NodeClient::builder("http://node.test")
        .transport(node.clone())
        .clock(node.clone())
        .build();
    let signed = NodeClient::builder("http://node.test")
        .transport(node.clone())
        .clock(node.clone())
        .signer(issuer.clone())
        .build();

    let _down = fault::unavailable();
    let err = unsigned
        .issue(std::slice::from_ref(&commitment), None, None)
        .await
        .unwrap_err();
    assert!(is_randomness(&err));
    let err = signed
        .issue(std::slice::from_ref(&commitment), Some("R"), None)
        .await
        .unwrap_err();
    assert!(is_randomness(&err));
    let err = signed.get_operation("op-1").await.unwrap_err();
    assert!(is_randomness(&err));
    assert_eq!(node.sent.load(Ordering::SeqCst), 0);
}

#[test]
fn jitter_falls_back_to_the_midpoint() {
    let _down = fault::unavailable();
    assert_eq!(SystemClock.random(), 0.5);
}

/// One scripted answer. Status 0 is no answer at all; `fail` makes the random
/// source unavailable once the answer is given, as if it failed between two
/// attempts.
#[derive(Clone)]
struct Answer {
    status: u16,
    body: String,
    retry_after: Option<String>,
    fail: bool,
}

fn answer(status: u16, body: &str) -> Answer {
    Answer {
        status,
        body: body.to_owned(),
        retry_after: None,
        fail: false,
    }
}

impl Answer {
    fn then_fail(mut self) -> Self {
        self.fail = true;
        self
    }

    fn pause(mut self, seconds: &str) -> Self {
        self.retry_after = Some(seconds.to_owned());
        self
    }
}

/// Plays scripted answers in order, the last one repeating, and records each
/// request's body and authentication header.
struct ScriptedNode {
    answers: Mutex<VecDeque<Answer>>,
    sent: Mutex<Vec<(Vec<u8>, Option<String>)>>,
}

impl ScriptedNode {
    fn new(answers: Vec<Answer>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into()),
            sent: Mutex::new(vec![]),
        })
    }

    fn then(&self, next: Answer) {
        let mut answers = self.answers.lock().unwrap();
        answers.clear();
        answers.push_back(next);
    }

    fn bodies(&self) -> Vec<Vec<u8>> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.0.clone())
            .collect()
    }

    fn auth(&self) -> Vec<Option<String>> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.1.clone())
            .collect()
    }

    fn request_ids(&self) -> Vec<String> {
        self.bodies()
            .iter()
            .map(|b| {
                let v: serde_json::Value = serde_json::from_slice(b).unwrap();
                v["request_id"].as_str().unwrap().to_owned()
            })
            .collect()
    }

    fn client(self: &Arc<Self>, attempts: u32) -> NodeClient {
        NodeClient::builder("http://node.test")
            .transport(self.clone())
            .clock(self.clone())
            .retry_policy(RetryPolicy {
                max_attempts: Some(attempts),
                ..RetryPolicy::default()
            })
            .build()
    }
}

impl Transport for ScriptedNode {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, TransportError>> {
        let auth = request
            .headers
            .iter()
            .find(|(k, _)| k == "x-certcrypt-issuer-auth")
            .map(|(_, v)| v.clone());
        let body = request.body.clone().unwrap_or_default();
        // Answers name the request they answer: `$REQUEST_ID` stands for its id.
        let request_id = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["request_id"].as_str().map(str::to_owned))
            .unwrap_or_default();
        self.sent.lock().unwrap().push((body, auth));
        let next = {
            let mut answers = self.answers.lock().unwrap();
            if answers.len() > 1 {
                answers.pop_front().unwrap()
            } else {
                answers.front().cloned().unwrap()
            }
        };
        if next.fail {
            fault::set(true);
        }
        Box::pin(async move {
            if next.status == 0 {
                return Err(TransportError("timed out".into()));
            }
            Ok(HttpResponse {
                status: next.status,
                body: next.body.replace("$REQUEST_ID", &request_id),
                headers: next
                    .retry_after
                    .map(|r| vec![("retry-after".to_owned(), r)])
                    .unwrap_or_default(),
            })
        })
    }
}

impl Clock for ScriptedNode {
    fn now_ms(&self) -> f64 {
        0.0
    }

    fn sleep(&self, _: u64) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn random(&self) -> f64 {
        0.0
    }
}

const ACCEPTED: &str = r#"{"request_id": "$REQUEST_ID", "submission_set_id": "S", "results": [{"operation_id": "op_1", "commitment_index": 0, "state": {"state": "accepted", "upstream_operation_id": "U"}}]}"#;
const REFUSED: &str = r#"{"request_id": "$REQUEST_ID", "results": [], "state": {"state": "submission_failed", "error": "refused", "upstream_status": 400}}"#;
const UNMAPPED: &str = r#"{"request_id": "$REQUEST_ID", "results": [{"operation_id": "op_1", "state": {"state": "accepted"}}]}"#;

/// Resets the simulated source when a test ends, even on failure.
struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        fault::set(false);
    }
}

fn preferences() -> SettlementPreferences {
    SettlementPreferences {
        window_profile: "close_6h".into(),
        fallback_policy: FallbackPolicy::SlowerAllowed,
    }
}

// scenario: retry-auth-failure
#[tokio::test]
async fn a_retry_that_cannot_be_signed_reports_the_attempt_already_sent() {
    let _restore = Restore;
    let leaves = Arc::new(CountingLeafStore::default());
    let issuer = Arc::new(issuer(leaves.clone()));
    let commitment = issuer
        .prepare(PrepareRequest::new(vec![text()]))
        .unwrap()
        .commitment;
    // The first attempt gets a 200 that cannot be read, and the source fails
    // before the retry can mint its challenge.
    let node = ScriptedNode::new(vec![answer(200, "not json").then_fail()]);
    let client = NodeClient::builder("http://node.test")
        .transport(node.clone())
        .clock(node.clone())
        .signer(issuer.clone())
        .build();

    let err = client
        .issue(std::slice::from_ref(&commitment), None, None)
        .await
        .unwrap_err();
    assert!(is_randomness(&err));
    assert!(err.request_sent(), "the first attempt was sent");
    assert!(err.outcome_unknown(), "and may have been accepted");
    let ids = node.request_ids();
    assert_eq!(ids.len(), 1, "the retry was not sent");
    assert_eq!(err.request_id(), Some(ids[0].as_str()));
    assert_eq!(leaves.next.load(Ordering::SeqCst), 1);
}

// scenario: reconcile-with-preferences
#[tokio::test]
async fn an_unconfirmed_issue_is_sent_again_byte_for_byte_without_a_new_leaf() {
    let _restore = Restore;
    let leaves = Arc::new(CountingLeafStore::default());
    let node = ScriptedNode::new(vec![answer(200, "not json").then_fail()]);
    let certcrypt = Certcrypt::with_client(issuer(leaves.clone()), node.client(5));

    let unconfirmed = match certcrypt
        .issue(PrepareRequest::new(vec![text()]), Some(preferences()))
        .await
    {
        Err(CertcryptError::Unconfirmed(unconfirmed)) => unconfirmed,
        other => panic!("expected an unconfirmed submission, got {other:?}"),
    };
    assert!(is_randomness(&*unconfirmed));
    assert_eq!(unconfirmed.prepared().len(), 1);
    assert_eq!(unconfirmed.settlement_preferences(), Some(&preferences()));
    assert_eq!(leaves.next.load(Ordering::SeqCst), 1);

    fault::set(false);
    node.then(answer(200, ACCEPTED));
    let result = certcrypt
        .submit(unconfirmed.prepared(), unconfirmed.retry_options())
        .await
        .unwrap();
    assert_eq!(result.handles.len(), 1);
    let bodies = node.bodies();
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0], bodies[1], "the same request body, byte for byte");
    let body: serde_json::Value = serde_json::from_slice(&bodies[0]).unwrap();
    assert_eq!(body["request_id"], unconfirmed.request_id());
    assert_eq!(
        body["settlement_preferences"],
        json!({"window_profile": "close_6h", "fallback_policy": "slower_allowed"})
    );
    let auth = node.auth();
    assert!(auth.iter().all(Option::is_some));
    assert_ne!(auth[0], auth[1], "only the authentication is fresh");
    assert_eq!(leaves.next.load(Ordering::SeqCst), 1, "no second leaf");
}

/// Submit one freshly prepared commitment against `answers` and return the error.
async fn submit_error(answers: Vec<Answer>, attempts: u32) -> (CertcryptError, Arc<ScriptedNode>) {
    let node = ScriptedNode::new(answers);
    let certcrypt = Certcrypt::with_client(issuer(Arc::default()), node.client(attempts));
    let prepared = certcrypt
        .prepare(PrepareRequest::new(vec![text()]))
        .await
        .unwrap();
    let err = certcrypt
        .submit(std::slice::from_ref(&prepared), SubmitOptions::default())
        .await
        .unwrap_err();
    (err, node)
}

// scenario: nothing-sent
#[tokio::test]
async fn a_submission_that_sent_nothing_is_a_node_error() {
    let _restore = Restore;
    let node = ScriptedNode::new(vec![answer(200, ACCEPTED)]);
    let certcrypt = Certcrypt::with_client(issuer(Arc::default()), node.client(5));
    let prepared = certcrypt
        .prepare(PrepareRequest::new(vec![text()]))
        .await
        .unwrap();
    fault::set(true);
    match certcrypt
        .submit(std::slice::from_ref(&prepared), SubmitOptions::default())
        .await
    {
        Err(CertcryptError::Node(err)) => {
            assert!(!err.request_sent());
            assert!(!err.outcome_unknown());
            assert_eq!(err.request_id(), None);
        }
        other => panic!("expected a node error, got {other:?}"),
    }
    assert!(node.request_ids().is_empty());
}

// scenario: first-attempt-refusal
#[tokio::test]
async fn a_refusal_on_the_first_attempt_is_a_node_error() {
    let (err, node) = submit_error(vec![answer(422, REFUSED)], 5).await;
    match err {
        CertcryptError::Node(err) => {
            assert!(err.request_sent());
            assert!(!err.outcome_unknown());
            assert_eq!(err.request_id(), Some(node.request_ids()[0].as_str()));
        }
        other => panic!("expected a node error, got {other:?}"),
    }
}

const JOURNAL_UNAVAILABLE: &str = r#"{"request_id": "$REQUEST_ID", "results": [], "state": {"state": "submission_failed", "error": "journal write failed"}}"#;

// scenario: pause-does-not-settle
#[tokio::test]
async fn a_pause_the_node_asked_for_does_not_settle_the_attempt() {
    // The node answers 503 with Retry-After when the service accepted the
    // request but the node could not record it: the pause is waited out, not
    // trusted.
    let (err, node) = submit_error(
        vec![
            answer(503, JOURNAL_UNAVAILABLE).pause("1"),
            answer(400, "{}"),
        ],
        5,
    )
    .await;
    let CertcryptError::Unconfirmed(unconfirmed) = &err else {
        panic!("expected an unconfirmed submission, got {err:?}");
    };
    assert_eq!(unconfirmed.error().status(), Some(400));
    assert_eq!(node.request_ids().len(), 2);
}

// scenario: timeout-exhausted
#[tokio::test]
async fn a_timeout_without_a_conclusive_answer_is_unconfirmed() {
    let (err, node) = submit_error(vec![answer(0, "")], 2).await;
    assert!(matches!(err, CertcryptError::Unconfirmed(_)), "got {err:?}");
    assert_eq!(node.request_ids().len(), 2);
}

// scenario: unreadable-2xx
#[tokio::test]
async fn an_unreadable_success_is_unconfirmed() {
    let (err, _) = submit_error(vec![answer(200, "not json")], 1).await;
    assert!(matches!(err, CertcryptError::Unconfirmed(_)), "got {err:?}");
}

// scenario: unmapped-indices
#[tokio::test]
async fn a_success_that_cannot_be_mapped_to_the_commitments_is_unconfirmed() {
    let (err, _) = submit_error(vec![answer(200, UNMAPPED)], 5).await;
    assert!(matches!(err, CertcryptError::Unconfirmed(_)), "got {err:?}");
}

// scenario: refusal-after-uncertain
#[tokio::test]
async fn a_refusal_after_an_uncertain_attempt_does_not_settle_it() {
    let (err, node) = submit_error(vec![answer(502, ""), answer(400, "{}")], 5).await;
    let unconfirmed = match err {
        CertcryptError::Unconfirmed(unconfirmed) => unconfirmed,
        other => panic!("expected an unconfirmed submission, got {other:?}"),
    };
    assert_eq!(unconfirmed.error().status(), Some(400));
    assert_eq!(node.request_ids().len(), 2);
}

// scenario: no-recovery-data-leak
#[tokio::test]
async fn an_unconfirmed_submission_does_not_print_its_commitments() {
    let (err, _) = submit_error(vec![answer(200, "not json")], 1).await;
    let CertcryptError::Unconfirmed(unconfirmed) = &err else {
        panic!("expected an unconfirmed submission, got {err:?}");
    };
    let commitment = serde_json::to_string(&unconfirmed.prepared()[0].commitment).unwrap();
    let evidence_digest = &commitment[commitment.len() / 2..commitment.len() / 2 + 24];
    for shown in [format!("{err}"), format!("{err:?}")] {
        assert!(shown.contains(unconfirmed.request_id()));
        assert!(!shown.contains(evidence_digest), "{shown}");
    }
}

const NO_OPERATION_ID: &str = r#"{"request_id": "$REQUEST_ID", "results": [{"commitment_index": 0, "state": {"state": "accepted"}}]}"#;
const EMPTY_OPERATION_ID: &str = r#"{"request_id": "$REQUEST_ID", "results": [{"operation_id": "", "commitment_index": 0, "state": {"state": "accepted"}}]}"#;
const ONE_OF_TWO_WITHOUT_ID: &str = r#"{"request_id": "$REQUEST_ID", "results": [{"operation_id": "op_1", "commitment_index": 0, "state": {"state": "accepted"}}, {"commitment_index": 1, "state": {"state": "accepted"}}]}"#;
const BOTH_ACCEPTED: &str = r#"{"request_id": "$REQUEST_ID", "results": [{"operation_id": "op_1", "commitment_index": 0, "state": {"state": "accepted"}}, {"operation_id": "op_2", "commitment_index": 1, "state": {"state": "accepted"}}]}"#;

// scenario: final-member-without-operation-id
#[tokio::test]
async fn an_accepted_member_without_an_operation_id_is_unconfirmed() {
    let (err, node) = submit_error(vec![answer(200, NO_OPERATION_ID)], 1).await;
    let CertcryptError::Unconfirmed(unconfirmed) = &err else {
        panic!("expected an unconfirmed submission, got {err:?}");
    };
    assert_eq!(unconfirmed.request_id(), node.request_ids()[0]);
    assert!(unconfirmed.error().request_sent());
}

// scenario: final-member-empty-operation-id
#[tokio::test]
async fn an_accepted_member_with_an_empty_operation_id_is_unconfirmed() {
    let (err, _) = submit_error(vec![answer(200, EMPTY_OPERATION_ID)], 1).await;
    assert!(matches!(err, CertcryptError::Unconfirmed(_)), "got {err:?}");
}

// scenario: redirect-answer
#[tokio::test]
async fn a_redirect_does_not_settle_the_attempt() {
    let (err, _) = submit_error(vec![answer(302, "")], 1).await;
    assert!(matches!(err, CertcryptError::Unconfirmed(_)), "got {err:?}");
}

// scenario: whole-set-refusal-first-attempt
#[tokio::test]
async fn a_whole_set_refusal_on_the_first_attempt_is_a_node_error() {
    let (err, node) = submit_error(vec![answer(200, WHOLE_SET_REFUSED)], 5).await;
    let CertcryptError::Node(err) = err else {
        panic!("expected a node error, got {err:?}");
    };
    assert_eq!(err.to_string(), "submit failed: pre_evaluation_rejected");
    assert_eq!(err.request_id(), Some(node.request_ids()[0].as_str()));
    assert!(err.request_sent());
    assert!(!err.outcome_unknown());
    assert_eq!(node.request_ids().len(), 1);
    let (err, _) = submit_error(vec![answer(422, REFUSED)], 5).await;
    assert!(matches!(err, CertcryptError::Node(_)), "got {err:?}");
}

// scenario: batch-member-without-operation-id
#[tokio::test]
async fn a_batch_with_one_member_without_an_operation_id_is_sent_again_unchanged() {
    let _restore = Restore;
    let leaves = Arc::new(CountingLeafStore::default());
    let node = ScriptedNode::new(vec![answer(200, ONE_OF_TWO_WITHOUT_ID)]);
    let certcrypt = Certcrypt::with_client(issuer(leaves.clone()), node.client(1));
    let mut prepared = Vec::new();
    for _ in 0..2 {
        prepared.push(
            certcrypt
                .prepare(PrepareRequest::new(vec![text()]))
                .await
                .unwrap(),
        );
    }
    let options = SubmitOptions {
        settlement_preferences: Some(preferences()),
        request_id: None,
    };
    let unconfirmed = match certcrypt.submit(&prepared, options).await {
        Err(CertcryptError::Unconfirmed(unconfirmed)) => unconfirmed,
        other => panic!("expected an unconfirmed submission, got {other:?}"),
    };
    assert_eq!(unconfirmed.prepared(), &prepared[..]);

    node.then(answer(200, BOTH_ACCEPTED));
    let result = certcrypt
        .submit(unconfirmed.prepared(), unconfirmed.retry_options())
        .await
        .unwrap();
    assert_eq!(result.handles.len(), 2);
    assert_eq!(result.handles[1].operation_id, "op_2");
    let bodies = node.bodies();
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0], bodies[1], "the same request body, byte for byte");
    let body: serde_json::Value = serde_json::from_slice(&bodies[0]).unwrap();
    assert_eq!(body["settlement_preferences"]["window_profile"], "close_6h");
    assert_eq!(leaves.next.load(Ordering::SeqCst), 2, "no new leaf");
}

// scenario: empty-request-id
#[tokio::test]
async fn an_empty_request_id_is_replaced_by_a_generated_one() {
    let _restore = Restore;
    let node = ScriptedNode::new(vec![answer(200, ACCEPTED)]);
    let certcrypt = Certcrypt::with_client(
        issuer(Arc::new(CountingLeafStore::default())),
        node.client(1),
    );
    let prepared = certcrypt
        .prepare(PrepareRequest::new(vec![text()]))
        .await
        .unwrap();
    let options = SubmitOptions {
        settlement_preferences: None,
        request_id: Some(String::new()),
    };
    certcrypt
        .submit(std::slice::from_ref(&prepared), options)
        .await
        .unwrap();
    node.client(1)
        .issue(std::slice::from_ref(&prepared.commitment), Some(""), None)
        .await
        .unwrap();
    let ids = node.request_ids();
    assert_eq!(ids.len(), 2);
    assert!(ids.iter().all(|id| !id.is_empty()), "got {ids:?}");
}

// scenario: issue-answer-vectors
#[tokio::test]
async fn every_shared_issue_answer_is_classified_as_expected() {
    let _restore = Restore;
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../tests/issue-answers.json")).unwrap();
    for vector in vectors["answers"].as_array().unwrap() {
        let id = vector["id"].as_str().unwrap();
        let count = vector["commitments"].as_u64().unwrap() as usize;
        let node = ScriptedNode::new(vec![
            answer(200, &vector["body"].to_string()),
            // A second attempt is a failure of the vector, not a retry.
            answer(599, ""),
        ]);
        let certcrypt = Certcrypt::with_client(
            issuer(Arc::new(CountingLeafStore::default())),
            node.client(1),
        );
        let mut prepared = Vec::new();
        for _ in 0..count {
            prepared.push(
                certcrypt
                    .prepare(PrepareRequest::new(vec![text()]))
                    .await
                    .unwrap(),
            );
        }
        let outcome = certcrypt.submit(&prepared, SubmitOptions::default()).await;
        let sent = node.request_ids();
        assert_eq!(sent.len(), 1, "{id}: one attempt");
        let expect = &vector["expect"];
        match (expect["outcome"].as_str().unwrap(), outcome) {
            ("handles", Ok(result)) => {
                assert_eq!(result.handles.len(), count, "{id}");
                for (i, handle) in result.handles.iter().enumerate() {
                    assert_eq!(handle.operation_id, expect["operation_ids"][i], "{id}");
                    assert_eq!(
                        handle.upstream_operation_id.as_deref(),
                        expect["upstream_operation_ids"][i].as_str(),
                        "{id}"
                    );
                    let exported = export_emission_handle(handle).unwrap();
                    let again =
                        export_emission_handle(&import_emission_handle(exported.clone()).unwrap())
                            .unwrap();
                    assert_eq!(
                        exported, again,
                        "{id}: the handle survives export and import"
                    );
                }
            }
            ("unknown", Err(CertcryptError::Unconfirmed(unconfirmed))) => {
                assert_eq!(unconfirmed.request_id(), sent[0], "{id}");
                assert_eq!(unconfirmed.prepared(), &prepared[..], "{id}");
            }
            ("refused", Err(CertcryptError::Node(err))) => {
                assert_eq!(err.request_id(), Some(sent[0].as_str()), "{id}");
                assert!(err.request_sent(), "{id}");
                assert!(!err.outcome_unknown(), "{id}");
            }
            (expected, got) => panic!("{id}: expected {expected}, got {got:?}"),
        }
    }
}

/// The recovery scenarios every issuer SDK covers, each named by a
/// `// scenario:` comment on its test in this file.
const RECOVERY_SCENARIOS: &[&str] = &[
    "nothing-sent",
    "first-attempt-refusal",
    "pause-does-not-settle",
    "timeout-exhausted",
    "unreadable-2xx",
    "unmapped-indices",
    "refusal-after-uncertain",
    "retry-auth-failure",
    "reconcile-with-preferences",
    "no-recovery-data-leak",
    "final-member-without-operation-id",
    "final-member-empty-operation-id",
    "batch-member-without-operation-id",
    "redirect-answer",
    "default-transport-redirects",
    "whole-set-refusal-first-attempt",
    "whole-set-refusal-after-uncertain",
    "member-state-not-object",
    "member-state-name-not-string",
    "member-not-object",
    "operation-id-not-string",
    "top-level-state-not-object",
    "empty-request-id",
    "issue-answer-vectors",
];

#[test]
fn every_recovery_scenario_has_a_test() {
    let source = include_str!("random_tests.rs");
    for id in RECOVERY_SCENARIOS {
        let tag = format!("// scenario: {id}\n");
        assert!(source.contains(&tag), "no test for {id}");
    }
}

const WHOLE_SET_REFUSED: &str = r#"{"request_id": "$REQUEST_ID", "results": [], "state": {"state": "pre_evaluation_rejected", "reason_code": "x", "message": "y"}}"#;

/// Submit one prepared commitment against a 200 carrying `body` and expect
/// the outcome to be unknown.
async fn assert_unconfirmed(body: &str) {
    let (err, node) = submit_error(vec![answer(200, body)], 5).await;
    let CertcryptError::Unconfirmed(unconfirmed) = &err else {
        panic!("expected an unconfirmed submission for {body}, got {err:?}");
    };
    assert_eq!(unconfirmed.request_id(), node.request_ids()[0]);
    assert_eq!(
        node.request_ids().len(),
        1,
        "an unusable answer is not retried"
    );
}

// scenario: whole-set-refusal-after-uncertain
#[tokio::test]
async fn a_whole_set_refusal_after_an_uncertain_attempt_is_unconfirmed() {
    let _restore = Restore;
    let leaves = Arc::new(CountingLeafStore::default());
    let node = ScriptedNode::new(vec![
        answer(200, "not json"),
        answer(200, WHOLE_SET_REFUSED),
    ]);
    let certcrypt = Certcrypt::with_client(issuer(leaves.clone()), node.client(5));
    let prepared = certcrypt
        .prepare(PrepareRequest::new(vec![text()]))
        .await
        .unwrap();
    let options = SubmitOptions {
        settlement_preferences: Some(preferences()),
        request_id: None,
    };
    let unconfirmed = match certcrypt
        .submit(std::slice::from_ref(&prepared), options)
        .await
    {
        Err(CertcryptError::Unconfirmed(unconfirmed)) => unconfirmed,
        other => panic!("expected an unconfirmed submission, got {other:?}"),
    };
    assert_eq!(
        unconfirmed.error().to_string(),
        "submit failed: pre_evaluation_rejected"
    );
    node.then(answer(200, ACCEPTED));
    certcrypt
        .submit(unconfirmed.prepared(), unconfirmed.retry_options())
        .await
        .unwrap();
    let bodies = node.bodies();
    assert_eq!(bodies.len(), 3);
    assert!(
        bodies.iter().all(|b| *b == bodies[0]),
        "the same bytes every time"
    );
    assert_eq!(leaves.next.load(Ordering::SeqCst), 1, "no new leaf");
}

// scenario: member-state-not-object
#[tokio::test]
async fn a_member_state_that_is_not_an_object_is_unconfirmed() {
    assert_unconfirmed(
        r#"{"request_id": "$REQUEST_ID", "results": [{"commitment_index": 0, "operation_id": "op1", "state": "accepted"}]}"#,
    )
    .await;
}

// scenario: member-state-name-not-string
#[tokio::test]
async fn a_member_state_name_that_is_not_a_string_is_unconfirmed() {
    for name in [r#"["accepted"]"#, "5"] {
        assert_unconfirmed(&format!(
            r#"{{"request_id": "$REQUEST_ID", "results": [{{"commitment_index": 0, "operation_id": "op1", "state": {{"state": {name}}}}}]}}"#
        ))
        .await;
    }
}

// scenario: member-not-object
#[tokio::test]
async fn a_member_that_is_not_an_object_is_unconfirmed() {
    assert_unconfirmed(r#"{"request_id": "$REQUEST_ID", "results": ["x"]}"#).await;
}

// scenario: operation-id-not-string
#[tokio::test]
async fn an_operation_id_that_is_not_a_string_is_unconfirmed() {
    assert_unconfirmed(
        r#"{"request_id": "$REQUEST_ID", "results": [{"commitment_index": 0, "operation_id": 7, "state": {"state": "accepted"}}]}"#,
    )
    .await;
}

// scenario: top-level-state-not-object
#[tokio::test]
async fn a_top_level_state_that_is_not_an_object_is_unconfirmed() {
    assert_unconfirmed(r#"{"request_id": "$REQUEST_ID", "results": [], "state": "rejected"}"#)
        .await;
}

#[tokio::test]
async fn a_null_operation_id_on_a_pending_member_is_retried() {
    let pending = r#"{"request_id": "$REQUEST_ID", "results": [{"commitment_index": 0, "operation_id": null, "state": {"state": "submission_failed"}}]}"#;
    let node = ScriptedNode::new(vec![answer(200, pending), answer(200, ACCEPTED)]);
    let certcrypt = Certcrypt::with_client(issuer(Arc::default()), node.client(5));
    let prepared = certcrypt
        .prepare(PrepareRequest::new(vec![text()]))
        .await
        .unwrap();
    certcrypt
        .submit(std::slice::from_ref(&prepared), SubmitOptions::default())
        .await
        .unwrap();
    assert_eq!(node.request_ids().len(), 2);
}

/// A local HTTP server that answers every request with `status` and
/// `Location: /elsewhere`, and a request to `/elsewhere` with 400. Returns its address and
/// the request lines it received.
async fn redirecting_node(status: u16) -> (String, Arc<Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                // Read the head, then as much body as Content-Length declares.
                loop {
                    let Ok(n) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    request.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&request);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if request.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&request);
                let line = text.lines().next().unwrap_or_default().to_owned();
                log.lock().unwrap().push(line.clone());
                let reply = if !line.contains(" /elsewhere ") {
                    format!(
                        "HTTP/1.1 {status} Moved\r\nLocation: /elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                        .to_owned()
                };
                let _ = socket.write_all(reply.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (address, seen)
}

// scenario: default-transport-redirects
#[tokio::test]
async fn the_default_transport_never_follows_a_redirect() {
    let commitment = issuer(Arc::default())
        .prepare(PrepareRequest::new(vec![text()]))
        .unwrap()
        .commitment;
    for status in [301, 302, 303, 307, 308] {
        let (address, seen) = redirecting_node(status).await;
        let client = NodeClient::builder(address)
            .retry_policy(RetryPolicy {
                max_attempts: Some(1),
                ..RetryPolicy::default()
            })
            .build();
        let err = client
            .issue(std::slice::from_ref(&commitment), None, None)
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(status));
        assert!(err.request_sent(), "{status}");
        assert!(err.outcome_unknown(), "{status}");
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["POST /v1/issue HTTP/1.1".to_owned()]
        );
    }
}

#[tokio::test]
async fn a_read_answered_with_a_redirect_fails_without_following_it() {
    for status in [301, 302, 303, 307, 308] {
        let (address, seen) = redirecting_node(status).await;
        let client = NodeClient::builder(address)
            .retry_policy(RetryPolicy {
                max_attempts: Some(1),
                ..RetryPolicy::default()
            })
            .build();
        let err = client.get_operation("op1").await.unwrap_err();
        assert_eq!(err.status(), Some(status));
        assert_eq!(
            *seen.lock().unwrap(),
            vec!["GET /v1/operations/op1 HTTP/1.1".to_owned()]
        );
    }
}
