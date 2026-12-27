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

//! The node client: retries, submits, reads, waits and the verification package.

mod support;

use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use certcrypt::client::{
    assemble_verification_package, is_past_settlement_estimate, next_poll_delay_ms, RequestSigner,
    VerificationContext, WaitOptions, WaitStrategy,
};
use certcrypt::retry::{
    decide_retry, parse_retry_after, RetryDecision, RetryPolicy, TransportOutcome,
    RETRY_AFTER_MAX_MS,
};
use certcrypt::{
    CapacityEvidence, LooseCommitment, OperationState, SettlementPreferences, SettlementProgress,
    SettlementWindowEstimate,
};
use serde_json::{json, Value};
use support::{FakeNode, Reply};

// --- the retry policy ---------------------------------------------------------------

#[test]
fn retry_after_is_read_as_whole_seconds_only() {
    assert_eq!(parse_retry_after(Some("30")), Some(30_000));
    assert_eq!(parse_retry_after(Some(" 7 ")), Some(7_000));
    assert_eq!(parse_retry_after(Some("\u{FEFF}7\u{3000}")), Some(7_000));
    assert_eq!(parse_retry_after(Some("+5")), None);
    assert_eq!(parse_retry_after(Some("1.5")), None);
    assert_eq!(
        parse_retry_after(Some("Wed, 21 Oct 2015 07:28:00 GMT")),
        None
    );
    assert_eq!(parse_retry_after(Some("")), None);
    assert_eq!(parse_retry_after(None), None);
}

#[test]
fn an_absurd_retry_after_is_clamped_not_refused() {
    let huge = "9".repeat(5000);
    assert!(parse_retry_after(Some(&huge)).is_some());
    let policy = RetryPolicy {
        max_elapsed_ms: None,
        max_attempts: None,
        backoff_base_ms: 200,
        backoff_cap_ms: 30_000,
    };
    assert_eq!(
        decide_retry(
            &policy,
            &TransportOutcome::Http {
                status: 503,
                retry_after: Some(huge)
            },
            0,
            0
        ),
        RetryDecision::WaitAsAsked {
            wait_ms: RETRY_AFTER_MAX_MS
        }
    );
}

#[test]
fn the_decision_table() {
    let policy = RetryPolicy::default();
    let http = |status| TransportOutcome::Http {
        status,
        retry_after: None,
    };
    assert_eq!(
        decide_retry(&policy, &http(400), 0, 0),
        RetryDecision::Return
    );
    assert_eq!(
        decide_retry(&policy, &http(404), 0, 0),
        RetryDecision::Return
    );
    for status in [408, 425, 429, 500, 503, 599] {
        assert!(matches!(
            decide_retry(&policy, &http(status), 0, 0),
            RetryDecision::Backoff { .. }
        ));
    }
    assert_eq!(
        decide_retry(&policy, &TransportOutcome::Transport, 2, 0),
        RetryDecision::Backoff { wait_ms_max: 800 }
    );
    assert_eq!(
        decide_retry(&policy, &TransportOutcome::Transport, 20, 0),
        RetryDecision::Backoff {
            wait_ms_max: 30_000
        }
    );
    // Never past the budget.
    assert_eq!(
        decide_retry(&policy, &TransportOutcome::Transport, 20, 119_500),
        RetryDecision::Backoff { wait_ms_max: 500 }
    );
    assert_eq!(
        decide_retry(&policy, &TransportOutcome::Transport, 0, 120_000),
        RetryDecision::GiveUp
    );
    let limited = RetryPolicy {
        max_attempts: Some(3),
        ..policy
    };
    assert_eq!(
        decide_retry(&limited, &TransportOutcome::Transport, 2, 0),
        RetryDecision::GiveUp
    );
    // A Retry-After only counts on 503 and 429.
    let asked = |status| TransportOutcome::Http {
        status,
        retry_after: Some("10".into()),
    };
    assert_eq!(
        decide_retry(&policy, &asked(503), 0, 0),
        RetryDecision::WaitAsAsked { wait_ms: 10_000 }
    );
    assert!(matches!(
        decide_retry(&policy, &asked(500), 0, 0),
        RetryDecision::Backoff { .. }
    ));
}

// --- submitting ----------------------------------------------------------------------

fn commitments() -> Vec<LooseCommitment> {
    serde_json::from_value(json!([{
        "capacity_evidence": serde_json::to_value(sample_evidence()).unwrap(),
        "operative": {"holder_id": "h", "pool_id": "p"}
    }]))
    .unwrap()
}

/// A real capacity evidence, so the commitment serializes as it would.
fn sample_evidence() -> capacity_artifacts::capacity_evidence::CapacityEvidence {
    use certcrypt::capacity_evidence::*;
    use certcrypt::keys::{holder_key_set_from_seed, MasterSeed};
    let set = holder_key_set_from_seed(&MasterSeed::from_bytes(&[3u8; 32]).unwrap(), 1).unwrap();
    let level1: SignedLevel1 = serde_json::from_value(json!({
        "level1_binding": {
            "system_id": "certcrypt", "rules_version": "rules/conformance",
            "system_root_fingerprint": "aa".repeat(32), "authorized_role": "capacity_commitment_holder",
            "authorization_issuer_kid": "kid-1", "valid_from": "2026-01-01T00:00:00Z",
            "valid_until": "2027-01-01T00:00:00Z", "holder_key_set_root": set.root(),
        },
        "level1_signature": {"alg": "composite", "mode": "AND", "signatures": [{"alg": "ML-DSA-65", "sig_b64": "AA=="}]},
    }))
    .unwrap();
    assemble_evidence(&EvidenceParams {
        signed_level1: &level1,
        certificate_commitment_digest: "cc".repeat(32),
        consumed_quantity: "0".into(),
        declared_effective_units: "1".into(),
        issued_at: "2026-06-01T00:00:00Z".into(),
        expires_at: "2026-06-02T00:00:00Z".into(),
        stable: &StableIdentifiers {
            holder_id: "h".into(),
            pool_id: "p".into(),
            authorization_id: "a".into(),
        },
        key_set: &set,
        leaf_index: 0,
        operation_salt: &[1u8; 32],
    })
    .unwrap()
}

fn accepted() -> Value {
    json!({
        "request_id": "$REQUEST_ID",
        "submission_set_id": "S",
        "results": [{"operation_id": "op_1", "commitment_index": 0,
                     "state": {"state": "accepted", "upstream_operation_id": "U"}}],
    })
}

fn request_ids(node: &FakeNode) -> Vec<String> {
    (0..node.calls())
        .map(|i| node.body(i)["request_id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn a_nodes_retry_after_is_waited_out_exactly_and_never_spends_an_attempt() {
    let node = FakeNode::scripted(vec![
        Reply::pause(503, "10"),
        Reply::pause(503, "10"),
        Reply::json(200, accepted()),
    ]);
    let client = node.client_with(
        certcrypt::NodeClient::builder("http://node.test").retry_policy(RetryPolicy {
            max_attempts: Some(1),
            ..RetryPolicy::default()
        }),
    );
    let response = client.issue(&commitments(), None, None).await.unwrap();
    assert_eq!(response.submission_set_id.as_deref(), Some("S"));
    assert_eq!(node.slept(), vec![10_000, 10_000]);
    let ids = request_ids(&node);
    assert!(
        ids.iter().all(|id| id == &ids[0]),
        "the same request_id every attempt"
    );
    assert_eq!(ids[0].len(), 26);
}

#[tokio::test]
async fn a_restart_with_the_port_closed_is_waited_out_by_time_not_by_a_count() {
    let mut replies = vec![Reply::Refuse; 12];
    replies.push(Reply::json(200, accepted()));
    let node = FakeNode::scripted(replies);
    node.client()
        .issue(&commitments(), None, None)
        .await
        .unwrap();
    assert_eq!(node.calls(), 13);
}

#[tokio::test]
async fn the_time_budget_ends_the_retrying_and_the_error_says_why() {
    let node = FakeNode::scripted(vec![Reply::text(503, "")]).jitter(0.5);
    let err = node
        .client_with(
            certcrypt::NodeClient::builder("http://node.test").retry_policy(RetryPolicy {
                max_elapsed_ms: Some(5_000),
                ..RetryPolicy::default()
            }),
        )
        .issue(&commitments(), None, None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("gave up after"), "{err}");
    assert_eq!(err.status(), Some(503));
}

#[tokio::test]
async fn a_requested_pause_longer_than_the_budget_gives_up_at_once() {
    let node = FakeNode::scripted(vec![Reply::pause(503, "600")]);
    let err = node
        .client()
        .issue(&commitments(), None, None)
        .await
        .unwrap_err();
    assert_eq!(node.calls(), 1);
    assert!(node.slept().is_empty());
    assert_eq!(err.retry_after_ms(), Some(600_000));
}

#[tokio::test]
async fn a_refusal_about_the_request_is_not_retried() {
    let node = FakeNode::scripted(vec![Reply::json(
        400,
        json!({"error": "bad_request", "message": "no"}),
    )]);
    let err = node
        .client()
        .issue(&commitments(), None, None)
        .await
        .unwrap_err();
    assert_eq!(node.calls(), 1);
    assert_eq!(err.code(), Some("bad_request"));
    assert_eq!(err.to_string(), "issue failed: HTTP 400 — bad_request: no");
}

#[tokio::test]
async fn an_upstream_422_refusal_is_not_retried_and_names_the_status() {
    let node = FakeNode::scripted(vec![Reply::json(
        422,
        json!({"request_id": "$REQUEST_ID", "results": [], "state": {"state": "submission_failed", "error": "refused", "upstream_status": 409}}),
    )]);
    let err = node
        .client()
        .issue(&commitments(), None, None)
        .await
        .unwrap_err();
    assert_eq!(node.calls(), 1);
    assert_eq!(err.code(), Some("submission_failed"));
    assert_eq!(err.upstream_status(), Some(409));
    assert_eq!(
        err.to_string(),
        "issue failed: HTTP 422 — submission_failed (upstream HTTP 409): refused"
    );
}

#[tokio::test]
async fn accepted_for_retry_and_a_pre_evaluation_rejection_are_final() {
    for state in [
        json!({"request_id": "$REQUEST_ID", "results": [{"operation_id": "op", "commitment_index": 0, "state": {"state": "accepted_for_retry"}}]}),
        json!({"request_id": "$REQUEST_ID", "results": [], "state": {"state": "pre_evaluation_rejected"}}),
    ] {
        let node = FakeNode::scripted(vec![Reply::json(200, state)]);
        node.client()
            .issue(&commitments(), None, None)
            .await
            .unwrap();
        assert_eq!(node.calls(), 1);
    }
    assert!(!OperationState::AcceptedForRetry.is_terminal());
}

#[tokio::test]
async fn invalid_indices_preserve_the_response_without_retrying() {
    for state in ["accepted", "submission_failed"] {
        for member in [
            json!({"state":{"state":state}}),
            json!({"state":{"state":state},"commitment_index":1}),
        ] {
            let body = json!({"results":[member]});
            let node = FakeNode::scripted(vec![
                Reply::json(200, body.clone()),
                Reply::json(200, accepted()),
            ]);
            let error = node
                .client()
                .issue(&commitments(), None, None)
                .await
                .unwrap_err();
            assert_eq!(error.status(), Some(200));
            assert_eq!(
                serde_json::from_str::<Value>(error.body().unwrap()).unwrap(),
                body
            );
            assert_eq!(node.calls(), 1);
        }
    }
}

#[tokio::test]
async fn a_submission_failed_or_unreadable_2xx_is_retried_as_the_same_request() {
    let node = FakeNode::scripted(vec![
        Reply::json(
            200,
            json!({"request_id": "$REQUEST_ID", "results": [], "state": {"state": "submission_failed"}}),
        ),
        Reply::text(200, "<html>"),
        Reply::json(200, json!([])),
        Reply::json(
            200,
            json!({"request_id": "$REQUEST_ID", "results":[{"commitment_index":0,"state":{"state":"submission_failed"}}]}),
        ),
        Reply::json(200, accepted()),
    ]);
    node.client()
        .issue(&commitments(), Some("01CALLERCHOSENID000000000A"), None)
        .await
        .unwrap();
    assert_eq!(node.calls(), 5);
    assert!(request_ids(&node)
        .iter()
        .all(|id| id == "01CALLERCHOSENID000000000A"));
}

#[tokio::test]
async fn a_submit_that_never_gets_a_readable_answer_gives_up_naming_it() {
    let node = FakeNode::scripted(vec![Reply::text(200, "not json")]).jitter(0.5);
    let err = node
        .client()
        .issue(&commitments(), None, None)
        .await
        .unwrap_err();
    assert!(err
        .to_string()
        .starts_with("issue failed: unparseable node response — gave up after"));
}

#[tokio::test]
async fn issue_refuses_an_empty_or_oversized_set_before_sending() {
    let node = FakeNode::scripted(vec![Reply::json(200, accepted())]);
    let client = node.client();
    assert!(client.issue(&[], None, None).await.is_err());
    let one = commitments().remove(0);
    let over = vec![one.clone(); certcrypt::MAX_SUBMISSION_SET_MEMBERS + 1];
    assert!(client.issue(&over, None, None).await.is_err());
    assert_eq!(node.calls(), 0);
}

#[tokio::test]
async fn the_elected_window_travels_snake_cased_and_is_omitted_when_none() {
    let node = FakeNode::scripted(vec![Reply::json(200, accepted())]);
    let client = node.client();
    client
        .issue(
            &commitments(),
            None,
            Some(&SettlementPreferences::new("close_6h")),
        )
        .await
        .unwrap();
    client.issue(&commitments(), None, None).await.unwrap();
    assert_eq!(
        node.body(0)["settlement_preferences"],
        json!({"window_profile": "close_6h", "fallback_policy": "reject"})
    );
    assert!(node.body(1).get("settlement_preferences").is_none());
    assert_eq!(node.request(0).url, "http://node.test/v1/issue");
}

// --- signing ---------------------------------------------------------------------------

#[derive(Default)]
struct RecordingSigner {
    auth: Mutex<Vec<(String, String)>>,
    reads: Mutex<Vec<String>>,
    learned: Mutex<Vec<(String, String)>>,
    silent: bool,
}

impl RequestSigner for RecordingSigner {
    fn issuer_auth_proof(
        &self,
        method: &str,
        url: &str,
        _body: &[u8],
    ) -> Result<Option<String>, certcrypt::SignerError> {
        let mut auth = self.auth.lock().unwrap();
        auth.push((method.into(), url.into()));
        Ok((!self.silent).then(|| format!("proof-{}", auth.len())))
    }
    fn read_proof(&self, resource: &str) -> Result<Option<String>, certcrypt::SignerError> {
        let mut reads = self.reads.lock().unwrap();
        reads.push(resource.into());
        Ok((!self.silent).then(|| format!("read-{}", reads.len())))
    }
    fn learn_upstream_id(&self, operation_id: &str, upstream: &str) {
        self.learned
            .lock()
            .unwrap()
            .push((operation_id.into(), upstream.into()));
    }
}

#[tokio::test]
async fn the_issuer_proof_is_the_only_credential_and_is_fresh_every_attempt() {
    let node = FakeNode::scripted(vec![
        Reply::text(503, ""),
        Reply::json(
            200,
            json!({"operation_id": "op", "state": {"state": "processing"}}),
        ),
    ]);
    let signer = Arc::new(RecordingSigner::default());
    let client = node
        .client_with(certcrypt::NodeClient::builder("http://node.test/").signer(signer.clone()));
    assert_eq!(client.base_url(), "http://node.test");
    client.get_operation("op").await.unwrap();
    assert_eq!(
        node.header(0, "x-certcrypt-issuer-auth").as_deref(),
        Some("proof-1")
    );
    assert_eq!(
        node.header(1, "x-certcrypt-issuer-auth").as_deref(),
        Some("proof-2")
    );
    assert_eq!(
        node.header(0, "x-certcrypt-issuer-read").as_deref(),
        Some("read-1")
    );
    assert_eq!(
        node.header(1, "x-certcrypt-issuer-read").as_deref(),
        Some("read-2")
    );
    assert!(node.header(0, "authorization").is_none());
    assert_eq!(*signer.reads.lock().unwrap(), vec!["op", "op"]);
}

#[tokio::test]
async fn no_proof_header_is_sent_when_the_signer_has_none() {
    let node = FakeNode::scripted(vec![Reply::json(
        200,
        json!({"operation_id": "op", "state": {"state": "processing"}}),
    )]);
    let client = node.client_with(certcrypt::NodeClient::builder("http://node.test").signer(
        Arc::new(RecordingSigner {
            silent: true,
            ..Default::default()
        }),
    ));
    client.get_operation("op").await.unwrap();
    assert!(node.header(0, "x-certcrypt-issuer-auth").is_none());
    assert!(node.header(0, "x-certcrypt-issuer-read").is_none());
}

#[tokio::test]
async fn a_read_that_reveals_a_late_members_service_id_hands_it_over() {
    let node = FakeNode::scripted(vec![Reply::json(
        200,
        json!({"operation_id": "op", "state": {"state": "accepted", "upstream_operation_id": "U"}}),
    )]);
    let signer = Arc::new(RecordingSigner::default());
    let client =
        node.client_with(certcrypt::NodeClient::builder("http://node.test").signer(signer.clone()));
    client.get_operation("op").await.unwrap();
    assert_eq!(
        *signer.learned.lock().unwrap(),
        vec![("op".into(), "U".into())]
    );
}

// --- reading ---------------------------------------------------------------------------------

#[tokio::test]
async fn health_reports_instead_of_raising() {
    assert!(
        FakeNode::scripted(vec![Reply::text(200, "")])
            .client()
            .health()
            .await
    );
    assert!(
        !FakeNode::scripted(vec![Reply::text(503, "")])
            .client()
            .health()
            .await
    );
    let refused = FakeNode::scripted(vec![Reply::Refuse]);
    assert!(!refused.client().health().await);
    assert_eq!(refused.calls(), 1, "never retried");
    assert_eq!(refused.request(0).timeout.as_secs(), 30);
}

#[tokio::test]
async fn reads_ride_out_transient_failures_but_not_a_404() {
    let node = FakeNode::scripted(vec![
        Reply::text(503, ""),
        Reply::Refuse,
        Reply::json(
            200,
            json!({"operation_id": "op", "state": {"state": "processing"}}),
        ),
    ]);
    node.client().get_operation("op").await.unwrap();
    assert_eq!(node.calls(), 3);

    let node = FakeNode::scripted(vec![Reply::text(404, "")]);
    let err = node.client().get_operation("op").await.unwrap_err();
    assert_eq!(node.calls(), 1);
    assert!(err.is_final_read_error());
}

#[tokio::test]
async fn a_relayed_service_body_is_normalized() {
    let cases = [
        (
            json!({"operation_id": "U", "status": "rejected", "reason_code": "window_unproven", "message": "m"}),
            OperationState::Rejected,
            Some("window_unproven"),
        ),
        (
            json!({"operation_id": "U", "status": "expired"}),
            OperationState::Expired,
            Some("expired"),
        ),
        (
            json!({"operation_id": "U", "status": "insufficient_capacity"}),
            OperationState::InsufficientCapacity,
            None,
        ),
        (
            json!({"operation_id": "U", "status": "independent_ready"}),
            OperationState::IndependentReady,
            None,
        ),
        (
            json!({"operation_id": "U", "status": "something_new"}),
            OperationState::Processing,
            None,
        ),
    ];
    for (body, state, reason) in cases {
        let record = FakeNode::scripted(vec![Reply::json(200, body)])
            .client()
            .get_operation("op")
            .await
            .unwrap();
        assert_eq!(record.state(), state);
        assert_eq!(record.reason_code(), reason);
    }
}

#[tokio::test]
async fn an_emission_is_read_by_its_digest_as_the_signed_resource() {
    let node = FakeNode::scripted(vec![Reply::json(
        200,
        json!({"operation_id": "U", "status": "independent_ready", "independence_proof": "cA==", "settlement_material": "bQ=="}),
    )]);
    let signer = Arc::new(RecordingSigner::default());
    let record = node
        .client_with(certcrypt::NodeClient::builder("http://node.test").signer(signer.clone()))
        .get_emission_by_commitment(&"ab".repeat(32))
        .await
        .unwrap();
    assert_eq!(record.state(), OperationState::IndependentReady);
    assert_eq!(
        node.request(0).url,
        format!(
            "http://node.test/v1/emissions/by-commitment/{}",
            "ab".repeat(32)
        )
    );
    assert_eq!(*signer.reads.lock().unwrap(), vec!["ab".repeat(32)]);
}

#[tokio::test]
async fn unresolved_emissions_sign_the_query_and_send_since_encoded() {
    let node = FakeNode::scripted(vec![Reply::json(
        200,
        json!({"emissions": [{"operation_id": "op", "status": "processing", "commitment_count": 2}, {}], "truncated": "yes"}),
    )]);
    let signer = Arc::new(RecordingSigner::default());
    let list = node
        .client_with(certcrypt::NodeClient::builder("http://node.test").signer(signer.clone()))
        .list_unresolved_emissions("2026-08-16T12:00:00+02:00", Some(10))
        .await
        .unwrap();
    assert_eq!(list.emissions.len(), 2);
    assert_eq!(list.emissions[0].commitment_count, 2);
    assert_eq!(list.emissions[1].operation_id, "");
    assert!(!list.truncated, "only an exact true is truncated");
    assert_eq!(
        node.request(0).url,
        "http://node.test/v1/emissions/unresolved?since=2026-08-16T12%3A00%3A00%2B02%3A00&limit=10"
    );
    assert_eq!(
        *signer.reads.lock().unwrap(),
        vec!["emissions:unresolved:2026-08-16T12:00:00+02:00"]
    );
}

#[tokio::test]
async fn dead_letters_are_listed_and_redriven_through_the_node() {
    let node = FakeNode::scripted(vec![
        Reply::text(503, ""),
        Reply::json(
            200,
            json!({"dead": [{"request_id": "r/1 x", "attempts": 4, "created_at_ms": 7, "last_error": "403"}]}),
        ),
        Reply::text(204, ""),
    ]);
    let client = node.client();
    let dead = client.list_dead_letters().await.unwrap();
    assert_eq!(dead[0].request_id, "r/1 x");
    assert_eq!(dead[0].attempts, 4);
    assert_eq!(dead[0].last_error.as_deref(), Some("403"));
    client.redrive_dead_letter("r/1 x(!)").await.unwrap();
    let redrive = node.request(2);
    assert_eq!(redrive.method, "POST");
    assert_eq!(
        redrive.url,
        "http://node.test/v1/outbox/dead/r%2F1%20x(!)/redrive"
    );
}

#[tokio::test]
async fn an_activation_refusal_carries_the_nodes_code_and_message() {
    let issuer = certcrypt::Issuer::builder(
        certcrypt::MasterSeed::from_bytes(&[7u8; 32]).unwrap(),
        "rules/conformance",
        "certcrypt",
        "ab".repeat(32),
    )
    .integration_key("ik")
    .build()
    .unwrap();
    let node = FakeNode::scripted(vec![Reply::json(
        409,
        json!({"error": "integration_key_replaced", "message": "use the latest key"}),
    )]);
    let err = node
        .client()
        .activate(&issuer.activation_request().unwrap())
        .await
        .unwrap_err();
    assert_eq!(node.calls(), 1);
    assert_eq!(err.status(), Some(409));
    assert_eq!(err.code(), Some("integration_key_replaced"));
    assert_eq!(
        err.to_string(),
        "activate failed: HTTP 409 — integration_key_replaced: use the latest key"
    );
    let body = node.body(0);
    assert_eq!(body["code"], "ik");
    assert!(body.get("valid_from").is_none());

    let node = FakeNode::scripted(vec![Reply::text(200, "<html>bad gateway</html>")]);
    let err = node
        .client()
        .activate(&issuer.activation_request().unwrap())
        .await
        .unwrap_err();
    assert_eq!(err.status(), None);
    assert_eq!(err.to_string(), "activate returned no JSON object");
}

// --- scheduling a wait --------------------------------------------------------------------------

fn instant_ms(stamp: &str) -> f64 {
    chrono::DateTime::parse_from_rfc3339(stamp)
        .unwrap()
        .timestamp_millis() as f64
}

fn window(target: Option<&str>, expected: Option<&str>) -> SettlementWindowEstimate {
    SettlementWindowEstimate {
        window_profile: "std".into(),
        window_profile_version: "v1".into(),
        target_close_by: target.map(str::to_owned),
        expected_settled_by: expected.map(str::to_owned),
    }
}

const CLOSE: &str = "2026-05-09T12:00:00Z";
const SETTLED: &str = "2026-05-09T12:00:15Z";

#[test]
fn a_wait_sleeps_until_the_window_instead_of_spinning() {
    let w = window(Some(CLOSE), None);
    let (delay, past_estimate) = next_poll_delay_ms(
        1,
        instant_ms(CLOSE) - 60_000.0,
        Some(&w),
        None,
        1000,
        300_000,
        0.0,
    );
    assert_eq!((delay, past_estimate), (63_000, false));
    // A far-future close cannot park the poller.
    let far = window(Some("2099-01-01T00:00:00Z"), None);
    assert_eq!(
        next_poll_delay_ms(1, 0.0, Some(&far), None, 1000, 30_000, 0.0).0,
        600_000
    );
    // Long past the close: past the estimate, and backs off.
    let passed = window(Some("2020-01-01T00:00:00Z"), None);
    assert_eq!(
        next_poll_delay_ms(
            3,
            1_778_673_600_000.0,
            Some(&passed),
            None,
            1000,
            30_000,
            0.0
        ),
        (4000, true)
    );
}

#[test]
fn with_an_expected_settlement_instant_the_span_is_checked_every_5_s_and_past_it() {
    let w = window(Some(CLOSE), Some(SETTLED));
    let close = instant_ms(CLOSE);
    let at = |attempt, now: f64, cap, random| {
        next_poll_delay_ms(attempt, now, Some(&w), None, 1000, cap, random)
    };
    // A profile other than the fast windows: the first check 5 s after the
    // close, then every 5 s.
    assert_eq!(at(1, close - 20_000.0, 60_000, 0.0), (25_000, false));
    assert_eq!(at(2, close + 5_300.0, 60_000, 0.0), (4_700, false));
    assert_eq!(at(2, close + 7_000.0, 30_000, 0.0), (3_000, false));
    // After the last check inside the span, the expected instant plus 1 s.
    assert_eq!(at(2, close + 14_200.0, 60_000, 0.0), (1_800, false));
    assert_eq!(
        at(3, instant_ms(SETTLED) + 5_000.0, 30_000, 0.0),
        (5000, true)
    );
    // The spread only ever pushes a check later.
    assert_eq!(at(1, close - 20_000.0, 60_000, 0.5).0, 25_500);
    let late = at(1, close - 20_000.0, 60_000, 0.9999).0;
    assert!((25_000..=26_000).contains(&late));
}

#[test]
fn the_polling_interval_is_2_s_for_the_fast_windows_and_5_s_for_every_other_profile() {
    // The scheduled checks, in s after the close, and the interval while awaiting
    // irreversibility, in ms.
    let vectors: [(&str, &[f64], u64); 4] = [
        (
            "close_5s",
            &[2.0, 4.0, 6.0, 8.0, 10.0, 12.0, 14.0, 16.0],
            2000,
        ),
        (
            "close_30s",
            &[2.0, 4.0, 6.0, 8.0, 10.0, 12.0, 14.0, 16.0],
            2000,
        ),
        ("std", &[5.0, 10.0, 16.0], 5000),
        ("", &[5.0, 10.0, 16.0], 5000),
    ];
    let close = instant_ms(CLOSE);
    for (profile, checks, awaiting) in vectors {
        let w = SettlementWindowEstimate {
            window_profile: profile.into(),
            ..window(Some(CLOSE), Some(SETTLED))
        };
        let mut now = close - 20_000.0;
        let mut seen = Vec::new();
        for attempt in 1..=20 {
            let (delay, past_estimate) =
                next_poll_delay_ms(attempt, now, Some(&w), None, 1000, 60_000, 0.0);
            if past_estimate {
                break;
            }
            now += delay as f64;
            seen.push((now - close) / 1000.0);
        }
        assert_eq!(seen, checks, "the checks of {profile:?}");
        let progress = SettlementProgress {
            phase: "finality_pending".into(),
            progress_ppm: None,
            observed_at: None,
        };
        assert_eq!(
            next_poll_delay_ms(
                3,
                close + 4_000.0,
                Some(&w),
                Some(&progress),
                1000,
                60_000,
                0.0
            ),
            (awaiting, false),
            "awaiting irreversibility in {profile:?}"
        );
    }
}

#[test]
fn past_the_expected_instant_it_checks_every_5_s_for_5_minutes_then_backs_off() {
    let w = window(Some(CLOSE), Some(SETTLED));
    let due = instant_ms(SETTLED);
    let at = |now: f64, cap, random| next_poll_delay_ms(20, now, Some(&w), None, 1000, cap, random);
    // 37 s past the estimate the next check is 5 s away, not 30 s.
    assert_eq!(at(due + 37_000.0, 30_000, 0.5), (5500, true));
    assert_eq!(at(due + 300_000.0, 30_000, 0.0), (5000, true));
    assert_eq!(at(due + 300_001.0, 30_000, 0.0), (30_000, true));
    // A caller's backoff cap below the late interval still bounds it.
    assert_eq!(at(due + 5_000.0, 5, 0.0), (5, true));
}

#[test]
fn a_long_span_is_polled_densely_only_at_its_start() {
    let w = window(Some(CLOSE), Some("2026-05-09T12:10:00Z"));
    let close = instant_ms(CLOSE);
    let at = |now: f64| next_poll_delay_ms(2, now, Some(&w), None, 1000, 30_000, 0.0);
    // The 30th check is at close + 5 s + 29 x 5 s = close + 150 s.
    assert_eq!(at(close + 149_000.0), (1_000, false));
    let expected = instant_ms("2026-05-09T12:10:00Z") + 1_000.0 - (close + 150_500.0);
    assert_eq!(at(close + 150_500.0), (expected as u64, false));
}

#[test]
fn settled_and_waiting_for_irreversibility_it_checks_at_the_polling_interval_late_or_not() {
    let w = window(Some(CLOSE), Some(SETTLED));
    let fast = SettlementWindowEstimate {
        window_profile: "close_30s".into(),
        ..window(Some(CLOSE), Some(SETTLED))
    };
    let progress = |phase: &str| SettlementProgress {
        phase: phase.into(),
        progress_ppm: Some(500_000),
        observed_at: None,
    };
    let awaiting_irreversibility = progress("finality_pending");
    assert_eq!(
        next_poll_delay_ms(
            2,
            instant_ms(CLOSE) + 4_000.0,
            Some(&w),
            Some(&awaiting_irreversibility),
            1000,
            30_000,
            0.0
        ),
        (5000, false)
    );
    assert_eq!(
        next_poll_delay_ms(
            9,
            instant_ms(SETTLED) + 55_000.0,
            Some(&fast),
            Some(&awaiting_irreversibility),
            1000,
            30_000,
            0.5
        ),
        (2500, true),
        "not the 30 s backoff cap"
    );
    // A phase this SDK does not know is not treated as waiting for irreversibility: the late interval.
    let unknown = progress("something_new");
    assert_eq!(
        next_poll_delay_ms(
            9,
            instant_ms(SETTLED) + 55_000.0,
            Some(&fast),
            Some(&unknown),
            1000,
            30_000,
            0.0
        )
        .0,
        5000
    );
}

#[test]
fn unparseable_instants_fall_back() {
    let w = window(Some(CLOSE), Some("not-a-timestamp"));
    assert_eq!(
        next_poll_delay_ms(
            1,
            instant_ms(CLOSE) - 20_000.0,
            Some(&w),
            None,
            1000,
            30_000,
            0.0
        ),
        (23_000, false)
    );
    let w = window(Some("not-a-timestamp"), None);
    assert_eq!(
        next_poll_delay_ms(1, 0.0, Some(&w), None, 1000, 30_000, 0.0),
        (1000, false)
    );
    let delays: Vec<u64> = (1..=5)
        .map(|a| next_poll_delay_ms(a, 0.0, None, None, 1000, 8000, 0.0).0)
        .collect();
    assert_eq!(delays, vec![1000, 2000, 4000, 8000, 8000]);
}

#[test]
fn settlement_is_past_the_estimate_only_strictly_after_the_scheduled_instant() {
    let w = window(Some(CLOSE), Some(SETTLED));
    let due = instant_ms(SETTLED);
    assert!(!is_past_settlement_estimate(Some(&w), due));
    assert!(is_past_settlement_estimate(Some(&w), due + 1.0));
    assert!(!is_past_settlement_estimate(None, due));
}

// --- waiting ---------------------------------------------------------------------------------------

const T0: &str = "2026-08-16T12:00:00Z";
const OP: &str = "01J0000000000000000000000A";

fn processing(target: Option<&str>, expected: Option<&str>, progress: Option<Value>) -> Reply {
    let mut w = json!({"window_profile": "profile_a", "window_profile_version": "2026-07-02"});
    if let Some(t) = target {
        w["target_close_by"] = json!(t);
    }
    if let Some(e) = expected {
        w["expected_settled_by"] = json!(e);
    }
    let mut body = json!({"operation_id": OP, "status": "processing", "settlement_window": w});
    if let Some(p) = progress {
        body["settlement_progress"] = p;
    }
    Reply::json(200, body)
}

fn ready() -> Reply {
    Reply::json(
        200,
        json!({"operation_id": OP, "status": "independent_ready"}),
    )
}

fn recorder() -> (Arc<Mutex<Vec<certcrypt::WaitProgress>>>, WaitOptions) {
    let seen = Arc::new(Mutex::new(vec![]));
    let sink = seen.clone();
    let options = WaitOptions {
        on_progress: Some(Arc::new(move |p: &certcrypt::WaitProgress| {
            sink.lock().unwrap().push(p.clone())
        })),
        ..Default::default()
    };
    (seen, options)
}

fn auto(options: WaitOptions) -> WaitOptions {
    WaitOptions {
        strategy: Some(WaitStrategy::Auto),
        backoff_base_ms: Some(5),
        backoff_cap_ms: Some(5),
        ..options
    }
}

#[tokio::test]
async fn the_progress_message_reads_the_same_in_every_sdk() {
    let node = FakeNode::scripted(vec![
        processing(Some("2026-08-16T12:01:00Z"), None, None),
        ready(),
    ])
    .at(instant_ms(T0));
    let (seen, options) = recorder();
    let record = node
        .client()
        .wait_for_operation(
            OP,
            &WaitOptions {
                backoff_cap_ms: Some(30_000),
                ..options
            },
        )
        .await
        .unwrap();
    assert_eq!(record.state(), OperationState::IndependentReady);
    assert_eq!(
        seen.lock().unwrap()[0].message,
        "still processing after 1s — waiting for settlement window profile_a to close \
         (~2026-08-16T12:01:00Z); next check in 63s"
    );
}

#[tokio::test]
async fn while_settlement_is_expected_later_the_message_names_the_expected_instant() {
    let node = FakeNode::scripted(vec![
        processing(
            Some("2026-08-16T12:00:20Z"),
            Some("2026-08-16T12:00:35Z"),
            None,
        ),
        ready(),
    ])
    .at(instant_ms(T0));
    let (seen, options) = recorder();
    node.client()
        .wait_for_operation(
            OP,
            &WaitOptions {
                backoff_cap_ms: Some(60_000),
                ..options
            },
        )
        .await
        .unwrap();
    assert_eq!(
        node.slept(),
        vec![25_000],
        "one sleep to the first check, 5 s after the close"
    );
    let first = &seen.lock().unwrap()[0];
    assert!(!first.past_estimate);
    assert_eq!(
        first.message,
        "still processing after 1s — waiting for settlement window profile_a to close \
         (~2026-08-16T12:00:20Z), settlement estimated by ~2026-08-16T12:00:35Z; next check in 25s"
    );
}

#[tokio::test]
async fn past_the_expected_instant_the_message_says_it_is_taking_longer_than_the_estimate() {
    let node = FakeNode::scripted(vec![
        processing(
            Some("2026-08-16T11:59:00Z"),
            Some("2026-08-16T11:59:15Z"),
            None,
        ),
        ready(),
    ])
    .at(instant_ms(T0));
    let (seen, options) = recorder();
    node.client()
        .wait_for_operation(OP, &auto(options))
        .await
        .unwrap();
    let first = &seen.lock().unwrap()[0];
    assert!(first.past_estimate);
    assert_eq!(
        first.message,
        "still processing after 1s — taking longer than the operator's estimate \
         (2026-08-16T11:59:15Z, window profile_a); next check in 1s"
    );
}

#[tokio::test]
async fn a_settlement_waiting_for_irreversibility_says_so_and_progress_is_sticky() {
    let node = FakeNode::scripted(vec![
        processing(
            Some("2020-01-01T00:00:00.000Z"),
            None,
            Some(json!({"phase": "finality_pending", "progress_ppm": 743_000})),
        ),
        processing(Some("2020-01-01T00:00:00.000Z"), None, None),
        ready(),
    ])
    .at(instant_ms(T0));
    let (seen, options) = recorder();
    node.client()
        .wait_for_operation(OP, &auto(options))
        .await
        .unwrap();
    let seen = seen.lock().unwrap();
    assert!(seen[0].message.contains("irreversibility"));
    assert!(seen[0].message.contains("~74%"));
    assert!(!seen[0].message.contains("taking longer"));
    assert_eq!(
        seen[1].settlement.as_ref().unwrap().progress_ppm,
        Some(743_000)
    );
}

#[tokio::test]
async fn a_wait_that_runs_out_names_the_last_state_and_why_it_is_past_the_estimate() {
    let node = FakeNode::scripted(vec![processing(
        Some("2026-08-16T11:59:00Z"),
        Some("2026-08-16T11:59:15Z"),
        None,
    )])
    .at(instant_ms(T0));
    let err = node
        .client()
        .wait_for_operation(
            OP,
            &WaitOptions {
                interval_ms: Some(1000),
                max_attempts: Some(2),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "operation {OP} did not reach a terminal state after 2s (last state: processing); \
             operator estimated window profile_a settled by 2026-08-16T11:59:15Z — taking longer \
             than that estimate"
        )
    );
}

#[tokio::test]
async fn interval_or_max_attempts_select_the_fixed_schedule_and_max_wait_bounds_it() {
    let node = FakeNode::scripted(vec![processing(None, None, None)]).at(instant_ms(T0));
    let _ = node
        .client()
        .wait_for_operation(
            OP,
            &WaitOptions {
                max_attempts: Some(3),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(node.slept(), vec![1000, 1000, 1000]);

    let node = FakeNode::scripted(vec![processing(None, None, None)]).at(instant_ms(T0));
    let _ = node
        .client()
        .wait_for_operation(
            OP,
            &WaitOptions {
                interval_ms: Some(400),
                max_wait_ms: Some(1000),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(node.slept(), vec![400, 400, 200]);
}

#[tokio::test]
async fn a_callback_that_panics_never_breaks_the_wait() {
    let node = FakeNode::scripted(vec![processing(None, None, None), ready()]).at(instant_ms(T0));
    let options = WaitOptions {
        on_progress: Some(Arc::new(|_: &certcrypt::WaitProgress| {
            panic!("reporting failed")
        })),
        ..auto(WaitOptions::default())
    };
    let record = node
        .client()
        .wait_for_operation(OP, &options)
        .await
        .unwrap();
    assert_eq!(record.state(), OperationState::IndependentReady);
}

#[tokio::test]
async fn a_wait_rides_out_blips_sits_out_pauses_and_stops_on_final_errors() {
    let node = FakeNode::scripted(vec![
        Reply::text(500, ""),
        Reply::pause(503, "10"),
        Reply::Refuse,
        ready(),
    ]);
    node.client()
        .wait_for_operation(OP, &auto(WaitOptions::default()))
        .await
        .unwrap();
    assert!(node.slept().contains(&10_000));

    let node = FakeNode::scripted(vec![Reply::text(500, "")]);
    assert!(node
        .client()
        .wait_for_operation(OP, &auto(WaitOptions::default()))
        .await
        .is_err());
    assert_eq!(node.calls(), 5, "five failures in a row end the wait");

    let node = FakeNode::scripted(vec![Reply::json(
        403,
        json!({"error": "integration_not_active", "message": "inactive"}),
    )]);
    let err = node
        .client()
        .wait_for_operation(OP, &auto(WaitOptions::default()))
        .await
        .unwrap_err();
    assert_eq!(node.calls(), 1);
    assert_eq!(err.code(), Some("integration_not_active"));
}

// --- the verification package -------------------------------------------------------------------------

fn b64_json(value: Value) -> String {
    B64.encode(value.to_string())
}

fn context() -> VerificationContext {
    VerificationContext {
        rules_version: "rules/conformance".into(),
        system_id: "certcrypt".into(),
    }
}

/// Vectors shared byte for byte with the JS and Python SDKs: the inclusion
/// index of a member is the position of its own commitment id in the proof's
/// `consumed_commitment_ids`, never its position in the submit call.
fn inclusion_vectors() -> Value {
    serde_json::from_str(include_str!("inclusion-index.json")).unwrap()
}

fn vector_member(vectors: &Value, member: &Value) -> CapacityEvidence {
    let index = usize::try_from(member.as_u64().unwrap()).unwrap();
    serde_json::from_value(vectors["members"][index]["capacity_evidence"].clone()).unwrap()
}

fn vector_proof(case: &Value) -> Value {
    let mut proof = json!({"subtree_root": case["subtree_root"]});
    if let Some(ids) = case.get("consumed_commitment_ids") {
        proof["consumed_commitment_ids"] = ids.clone();
    }
    proof
}

#[test]
fn every_shared_inclusion_index_vector_gives_the_expected_proof_or_no_package() {
    let vectors = inclusion_vectors();
    let mut checked = 0;
    for case in vectors["cases"].as_array().unwrap() {
        for expectation in case["expect"].as_array().unwrap() {
            let evidence = vector_member(&vectors, &expectation["member"]);
            let result = assemble_verification_package(
                &b64_json(vector_proof(case)),
                &b64_json(json!({})),
                &json!({}),
                &evidence,
                &context(),
            );
            let label = format!("{}: member {}", case["id"], expectation["member"]);
            if expectation.get("refused") == Some(&Value::Bool(true)) {
                assert!(result.is_err(), "{label}");
            } else {
                assert_eq!(
                    result.expect(&label)["commitment_inclusion_proof"],
                    expectation["commitment_inclusion_proof"],
                    "{label}"
                );
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 11);
}

#[test]
fn the_package_has_the_closed_member_set_and_explains_a_proof_without_ids() {
    let vectors = inclusion_vectors();
    let case = &vectors["cases"][0];
    let evidence = vector_member(&vectors, &json!(0));
    let package = assemble_verification_package(
        &b64_json(vector_proof(case)),
        &b64_json(json!({"material": true})),
        &json!({"certificate": true}),
        &evidence,
        &context(),
    )
    .unwrap();
    let keys: Vec<&String> = package.as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        vec![
            "base_certificate",
            "capacity_evidence",
            "commitment_inclusion_proof",
            "independence_proof",
            "settlement_material",
            "verification_context"
        ]
    );
    assert_eq!(package["verification_context"]["system_id"], "certcrypt");

    let err = assemble_verification_package(
        &b64_json(json!({"consumed_commitment_ids": []})),
        &b64_json(json!({})),
        &json!({}),
        &evidence,
        &context(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("no consumed_commitment_ids"));
}

#[tokio::test]
async fn a_package_awaited_from_the_node_locates_the_commitment_by_its_id_too() {
    let vectors = inclusion_vectors();
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "accepted-set-out-of-call-order")
        .unwrap()
        .clone();
    for expectation in case["expect"].as_array().unwrap() {
        let node = FakeNode::scripted(vec![Reply::json(
            200,
            json!({
                "operation_id": OP,
                "state": {"state": "independent_ready"},
                "independence_proof": b64_json(vector_proof(&case)),
                "settlement_material": b64_json(json!({})),
            }),
        )]);
        let package = node
            .client()
            .build_verification_package(
                OP,
                &context(),
                &json!({}),
                &vector_member(&vectors, &expectation["member"]),
                &WaitOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            package["commitment_inclusion_proof"],
            expectation["commitment_inclusion_proof"]
        );
    }
}

#[tokio::test]
async fn a_package_is_refused_for_an_operation_that_did_not_settle() {
    let node = FakeNode::scripted(vec![Reply::json(
        200,
        json!({"operation_id": OP, "status": "rejected", "reason_code": "r"}),
    )]);
    let err = node
        .client()
        .build_verification_package(
            OP,
            &context(),
            &json!({}),
            &vector_member(&inclusion_vectors(), &json!(0)),
            &WaitOptions::default(),
        )
        .await
        .unwrap_err();
    assert!(err
        .to_string()
        .contains("is not independent_ready (state: rejected)"));
}

#[tokio::test]
async fn signing_errors_prevent_transport() {
    struct FailedSigner(bool);
    impl RequestSigner for FailedSigner {
        fn issuer_auth_proof(
            &self,
            _: &str,
            _: &str,
            _: &[u8],
        ) -> Result<Option<String>, certcrypt::SignerError> {
            Err("auth failed".into())
        }
        fn read_proof(&self, _: &str) -> Result<Option<String>, certcrypt::SignerError> {
            if self.0 {
                Err("read failed".into())
            } else {
                Ok(None)
            }
        }
        fn learn_upstream_id(&self, _: &str, _: &str) {}
    }
    for read in [true, false] {
        let node = FakeNode::scripted(vec![]);
        let client = node.client_with(
            certcrypt::NodeClient::builder("http://node.test").signer(Arc::new(FailedSigner(read))),
        );
        let error = client.get_operation("op").await.unwrap_err();
        assert_eq!(error.to_string(), "request signing failed");
        assert_eq!(
            std::error::Error::source(&error).unwrap().to_string(),
            if read { "read failed" } else { "auth failed" }
        );
        assert_eq!(node.calls(), 0);
    }
}
