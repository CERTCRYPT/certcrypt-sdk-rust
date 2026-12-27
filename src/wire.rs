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

//! Wire types of the node's HTTP surface, the SDK's only network peer.

use std::fmt;

use capacity_artifacts::capacity_evidence::CapacityEvidence;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::activation_message;
use crate::capacity_evidence::SignedLevel1;
use capacity_artifacts::capacity_evidence::OperationKeyDisclosure;

/// The state of one operation, as the node reports it.
///
/// Open on purpose: a node may report a state this SDK does not know yet, kept
/// in [`OperationState::Other`] rather than refused.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OperationState {
    /// The member was accepted and is waiting for settlement.
    Accepted,
    /// The member was refused.
    Rejected,
    /// The member repeats one already submitted.
    ReplayDetected,
    /// The integration lacks the capacity the member needs.
    InsufficientCapacity,
    /// The whole request was refused before any member was evaluated.
    PreEvaluationRejected,
    /// Delivery failed, but the node holds the request and will deliver it.
    /// Not terminal: poll, do not re-submit.
    AcceptedForRetry,
    /// Delivery failed for good.
    SubmissionFailed,
    /// Settlement is in progress.
    Processing,
    /// Settled: the verification package can be built.
    IndependentReady,
    /// The accepted member can no longer reach Independent and consumed nothing
    /// (`submission-set/1` §11.1). Re-submit under a fresh authorization.
    Expired,
    /// A state this SDK does not know.
    Other(String),
}

impl OperationState {
    /// The state named on the wire.
    pub fn from_name(name: &str) -> Self {
        match name {
            "accepted" => Self::Accepted,
            "rejected" => Self::Rejected,
            "replay_detected" => Self::ReplayDetected,
            "insufficient_capacity" => Self::InsufficientCapacity,
            "pre_evaluation_rejected" => Self::PreEvaluationRejected,
            "accepted_for_retry" => Self::AcceptedForRetry,
            "submission_failed" => Self::SubmissionFailed,
            "processing" => Self::Processing,
            "independent_ready" => Self::IndependentReady,
            "expired" => Self::Expired,
            other => Self::Other(other.to_owned()),
        }
    }

    /// The name used on the wire.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::ReplayDetected => "replay_detected",
            Self::InsufficientCapacity => "insufficient_capacity",
            Self::PreEvaluationRejected => "pre_evaluation_rejected",
            Self::AcceptedForRetry => "accepted_for_retry",
            Self::SubmissionFailed => "submission_failed",
            Self::Processing => "processing",
            Self::IndependentReady => "independent_ready",
            Self::Expired => "expired",
            Self::Other(name) => name,
        }
    }

    /// Whether no later read can change this state.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Rejected
                | Self::ReplayDetected
                | Self::InsufficientCapacity
                | Self::PreEvaluationRejected
                | Self::SubmissionFailed
                | Self::IndependentReady
                | Self::Expired
        )
    }
}

impl fmt::Display for OperationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The integration's fixed holder and pool, carried as routing context.
///
/// Safe in clear: the server re-derives the holder and pool pseudonyms from
/// these under the evidence's own `operation_salt` and refuses the member unless
/// they equal the signed ones (`submission-set/1` §7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operative {
    /// The capacity holder.
    pub holder_id: String,
    /// The capacity pool.
    pub pool_id: String,
}

/// One commitment as submitted: the whole member (`submission-set/1` §7.1).
///
/// The SDK signs only the holder's `capacity_evidence`, the one step nobody
/// else can perform. The node assembles one to many of these into a submission
/// set; the SDK never builds the set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LooseCommitment {
    /// The signed zero-data capacity evidence.
    pub capacity_evidence: CapacityEvidence,
    /// The integration's holder and pool.
    pub operative: Operative,
}

/// What to do when the elected settlement window cannot be honored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackPolicy {
    /// Fail rather than settle in another window.
    #[default]
    Reject,
    /// Settle in a slower window. A window is never moved to a faster one.
    SlowerAllowed,
}

/// The issuer's elected settlement window.
///
/// Operational only: never part of the submission set, the proof or anything a
/// verifier evaluates. A faster window changes when a certificate becomes
/// independently verifiable, never whether it is valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementPreferences {
    /// The window to settle under, e.g. `close_3min` or `close_6h`. Never a
    /// trust tier or a proof level.
    pub window_profile: String,
    /// What to do when that window cannot be honored.
    #[serde(default)]
    pub fallback_policy: FallbackPolicy,
}

impl SettlementPreferences {
    /// Elect `window_profile`, refusing any fallback.
    pub fn new(window_profile: impl Into<String>) -> Self {
        Self {
            window_profile: window_profile.into(),
            fallback_policy: FallbackPolicy::Reject,
        }
    }

    /// Set the fallback policy.
    pub fn with_fallback(mut self, fallback_policy: FallbackPolicy) -> Self {
        self.fallback_policy = fallback_policy;
        self
    }
}

/// One member's result in an issue response.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct MemberResult {
    /// The node's id for this member's operation. Empty when the node sent
    /// none, or sent `null`.
    #[serde(default, deserialize_with = "null_as_default")]
    pub operation_id: String,
    /// The member's position in the set as submitted.
    pub commitment_index: u64,
    /// The member's state object (`{"state": …, …}`).
    #[serde(default)]
    pub state: Value,
}

impl IssueResponse {
    pub(crate) fn check_indices(&self, count: usize) -> Result<(), &'static str> {
        if !self.results.is_empty()
            && (self.state.is_some()
                || self.results.len() != count
                || !(0..count).all(|i| self.results.iter().any(|r| r.commitment_index == i as u64)))
        {
            return Err("invalid commitment_index mapping");
        }
        Ok(())
    }
}

impl MemberResult {
    /// The member's state.
    pub fn state(&self) -> OperationState {
        OperationState::from_name(state_name(&self.state))
    }

    /// The server's id for this operation, when the member was accepted.
    pub fn upstream_operation_id(&self) -> Option<&str> {
        if self.state() != OperationState::Accepted {
            return None;
        }
        self.state
            .get("upstream_operation_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    }
}

/// The node's answer to a submission: either one result per member, or a
/// whole-request `state` when no member was evaluated. The two are exclusive.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct IssueResponse {
    /// The request's id.
    #[serde(default)]
    pub request_id: String,
    /// One result per member, when members were evaluated.
    #[serde(default, deserialize_with = "null_as_default")]
    pub results: Vec<MemberResult>,
    /// The submission set's id, when one was formed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_set_id: Option<String>,
    /// The whole-request outcome, set only when no member was evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<Value>,
}

/// A string that may be `null` on the wire, read as `""`.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// The `state` member of a state object, or `""`.
pub(crate) fn state_name(state: &Value) -> &str {
    match state {
        Value::String(s) => s,
        other => other.get("state").and_then(Value::as_str).unwrap_or(""),
    }
}

/// The body of `POST /v1/activate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActivationRequest {
    /// The integration key being redeemed.
    pub code: String,
    /// The root of the issuer's operation-key tree.
    pub holder_key_set_root: String,
    /// A leaf of that tree with its inclusion path.
    pub key_set_disclosure: OperationKeyDisclosure,
    /// That leaf's signature over [`activation_message`].
    pub key_set_possession_b64: String,
    /// The rules domain.
    pub rules_version: String,
    /// The system root fingerprint; the service refuses any other than its own.
    pub system_root_fingerprint: String,
    /// End of the authorization's validity. Its start is fixed by the service.
    pub valid_until: String,
}

impl ActivationRequest {
    /// The message [`ActivationRequest::key_set_possession_b64`] signs.
    pub fn possession_message(&self) -> String {
        activation_message(&self.code, &self.holder_key_set_root)
    }
}

/// How an activation succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationStatus {
    /// First activation.
    Redeemed,
    /// The same key-set root presented again; the binding is the same.
    AlreadyConsumedSameRoot,
}

/// A successful activation: the Level-1 binding and the identifiers bound to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationResult {
    /// The binding, exactly as the system domain signed it.
    pub signed_level1: SignedLevel1,
    /// The holder emission is attributed to.
    pub holder_id: String,
    /// The capacity pool.
    pub pool_id: String,
    /// How it succeeded.
    pub status: ActivationStatus,
}

/// Why an activation answer was refused. The checks run in this order, and each
/// names every field it refuses, in a fixed order.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ActivationResponseError {
    /// The body is not a JSON object.
    #[error("activate returned no JSON object")]
    NotAnObject,
    /// Required fields are absent or empty.
    #[error("activate returned no {}", .0.join(", "))]
    Missing(Vec<&'static str>),
    /// Fields have the wrong shape.
    #[error("activate returned a malformed {}", .0.join(", "))]
    Malformed(Vec<&'static str>),
    /// `status` is neither `redeemed` nor `already_consumed_same_root`.
    #[error("activate returned an unrecognized status")]
    UnrecognizedStatus,
}

const ACTIVATION_REQUIRED: [&str; 4] =
    ["level1_binding", "level1_signature", "holder_id", "pool_id"];

/// Whether a JSON value counts as carrying something: `null`, `""`, `0`,
/// `false`, `{}` and `[]` do not.
fn is_present(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

fn is_nonempty_str(value: Option<&Value>) -> bool {
    matches!(value, Some(Value::String(s)) if !s.is_empty())
}

/// The composite signature shape `level1_signature` must have: `alg`, `mode`
/// and one or more components, each with `alg` and `sig_b64`.
fn is_composite_signature(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    if !is_nonempty_str(obj.get("alg")) || !is_nonempty_str(obj.get("mode")) {
        return false;
    }
    let Some(components) = obj.get("signatures").and_then(Value::as_array) else {
        return false;
    };
    !components.is_empty()
        && components.iter().all(|c| {
            let Some(c) = c.as_object() else {
                return false;
            };
            is_nonempty_str(c.get("alg"))
                && is_nonempty_str(c.get("sig_b64"))
                && c.get("encoding").is_none_or(Value::is_string)
                && c.get("low_s").is_none_or(Value::is_boolean)
        })
}

/// Read a `POST /v1/activate` answer, failing closed.
///
/// Four refusals, in this order: the body is not a JSON object; a required
/// field is absent or empty; a field has the wrong shape; `status` is not a
/// success. Nothing is adopted until this returns.
pub fn parse_activation_response(body: &[u8]) -> Result<ActivationResult, ActivationResponseError> {
    let value: Value =
        serde_json::from_slice(body).map_err(|_| ActivationResponseError::NotAnObject)?;
    let Some(obj) = value.as_object() else {
        return Err(ActivationResponseError::NotAnObject);
    };

    let missing: Vec<&'static str> = ACTIVATION_REQUIRED
        .into_iter()
        .filter(|k| !is_present(obj.get(*k)))
        .collect();
    if !missing.is_empty() {
        return Err(ActivationResponseError::Missing(missing));
    }

    let mut malformed = Vec::new();
    if !obj["level1_binding"].is_object() {
        malformed.push("level1_binding");
    }
    if !is_composite_signature(&obj["level1_signature"]) {
        malformed.push("level1_signature");
    }
    for k in ["holder_id", "pool_id"] {
        if !obj[k].is_string() {
            malformed.push(k);
        }
    }
    if !malformed.is_empty() {
        return Err(ActivationResponseError::Malformed(malformed));
    }

    let status = match obj.get("status").and_then(Value::as_str) {
        Some("redeemed") => ActivationStatus::Redeemed,
        Some("already_consumed_same_root") => ActivationStatus::AlreadyConsumedSameRoot,
        _ => return Err(ActivationResponseError::UnrecognizedStatus),
    };

    // The shape checks passed; the typed binding is what every proof carries,
    // so a binding that does not fit it is refused here rather than later.
    let signed_level1: SignedLevel1 = serde_json::from_value(serde_json::json!({
        "level1_binding": obj["level1_binding"],
        "level1_signature": obj["level1_signature"],
    }))
    .map_err(|_| ActivationResponseError::Malformed(vec!["level1_binding"]))?;

    Ok(ActivationResult {
        signed_level1,
        holder_id: obj["holder_id"].as_str().unwrap_or_default().to_owned(),
        pool_id: obj["pool_id"].as_str().unwrap_or_default().to_owned(),
        status,
    })
}

/// When the node expects an operation's settlement window to close.
///
/// Operational only: never part of the submission set, the proof or anything a
/// verifier evaluates. It carries no amount and no capacity figure: an
/// operation's cost is committed and never revealed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementWindowEstimate {
    /// Opaque versioned label. Log it; schedule on the instants, never on it.
    #[serde(default)]
    pub window_profile: String,
    /// The profile's version.
    #[serde(default)]
    pub window_profile_version: String,
    /// RFC 3339 instant the window is expected to close: "not before", never a
    /// deadline. Absent when the node cannot name one yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_close_by: Option<String>,
    /// RFC 3339 instant by which the operator expects settlement to be final,
    /// so a read can return a terminal state. An estimate, not a promise and
    /// not proof material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_settled_by: Option<String>,
}

impl SettlementWindowEstimate {
    /// Read the field from a JSON value; `null`, absent or empty is no window.
    pub fn from_value(value: Option<&Value>) -> Option<Self> {
        match value? {
            Value::Object(o) if !o.is_empty() => {
                let text = |k: &str| o.get(k).and_then(Value::as_str).map(str::to_owned);
                Some(Self {
                    window_profile: text("window_profile").unwrap_or_default(),
                    window_profile_version: text("window_profile_version").unwrap_or_default(),
                    target_close_by: text("target_close_by"),
                    expected_settled_by: text("expected_settled_by"),
                })
            }
            _ => None,
        }
    }
}

/// Advisory progress of an in-flight settlement.
///
/// Not a verdict and never a substitute for the artifacts: the operation's
/// state remains the authority. `finality_pending` is not verifiable evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementProgress {
    /// `queued`, `finality_pending` or `final`. Open: a later phase may appear,
    /// so match the ones you know and fall through on the rest.
    pub phase: String,
    /// Progress toward irreversibility, in millionths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_ppm: Option<u64>,
    /// When the operator last sampled the substrate. An observation time, not
    /// the settlement's temporal claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<String>,
}

impl SettlementProgress {
    /// Read only the three known fields, so nothing else the wire carries
    /// reaches the caller and its logs. A body without a string `phase` carries
    /// no progress.
    pub fn from_value(value: Option<&Value>) -> Option<Self> {
        let o = value?.as_object()?;
        Some(Self {
            phase: o.get("phase")?.as_str()?.to_owned(),
            progress_ppm: o
                .get("progress_ppm")
                .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64))),
            observed_at: o
                .get("observed_at")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }
}

/// One operation read from the node, in either of the node's two shapes: its
/// own record with `state`, or the service's body relayed verbatim with
/// `status`.
#[derive(Debug, Clone, PartialEq)]
pub struct OperationRecord {
    /// The operation's id.
    pub operation_id: String,
    /// The state object (`{"state": …, …}`).
    pub state: Value,
    /// The submission's request id, when the node reports it.
    pub request_id: Option<String>,
    /// Base64 of the canonical independence proof, on `independent_ready`.
    pub independence_proof: Option<String>,
    /// Base64 of the canonical settlement material, on `independent_ready`.
    pub settlement_material: Option<String>,
    /// The window the node expects to settle in.
    pub settlement_window: Option<SettlementWindowEstimate>,
    /// How far the settlement has come.
    pub settlement_progress: Option<SettlementProgress>,
}

impl OperationRecord {
    /// Normalize either shape.
    pub fn from_value(data: &Value) -> Self {
        let text = |k: &str| data.get(k).and_then(Value::as_str).map(str::to_owned);
        let state = match data.get("state") {
            Some(s) if !s.is_null() => s.clone(),
            _ if data.get("status").is_some() => state_from_service_status(data),
            _ => Value::Object(Default::default()),
        };
        Self {
            operation_id: text("operation_id").unwrap_or_default(),
            state,
            request_id: text("request_id"),
            independence_proof: text("independence_proof"),
            settlement_material: text("settlement_material"),
            settlement_window: SettlementWindowEstimate::from_value(data.get("settlement_window")),
            settlement_progress: SettlementProgress::from_value(data.get("settlement_progress")),
        }
    }

    /// The operation's state.
    pub fn state(&self) -> OperationState {
        OperationState::from_name(state_name(&self.state))
    }

    /// The state's `reason_code`, when it carries one.
    pub fn reason_code(&self) -> Option<&str> {
        self.state.get("reason_code").and_then(Value::as_str)
    }
}

/// Map a service body relayed verbatim to a state object. Every known terminal
/// status is mapped explicitly, so a wait never polls a finished operation;
/// only an unknown status reads as `processing`.
fn state_from_service_status(data: &Value) -> Value {
    let status = data
        .get("status")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("processing");
    let operation_id = data
        .get("operation_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let text = |k: &str, fallback: &str| {
        data.get(k)
            .and_then(Value::as_str)
            .unwrap_or(fallback)
            .to_owned()
    };
    match status {
        "independent_ready" => {
            serde_json::json!({"state": "independent_ready", "upstream_operation_id": operation_id})
        }
        "rejected" | "expired" => serde_json::json!({
            "state": status,
            "reason_code": text("reason_code", status),
            "message": text("message", ""),
        }),
        "insufficient_capacity" => serde_json::json!({"state": "insufficient_capacity"}),
        _ => serde_json::json!({"state": "processing", "upstream_operation_id": operation_id}),
    }
}

/// An emission read by the digest of its capacity evidence: what the issuer
/// does not hold already, the proof and the settlement material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmissionRecord {
    /// The service's id for the operation.
    pub operation_id: String,
    /// The service's status.
    pub status: String,
    /// Why it ended, when it ended without a proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    /// Base64 of the canonical independence proof, on `independent_ready`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub independence_proof: Option<String>,
    /// Base64 of the settlement material, on `independent_ready`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_material: Option<String>,
    /// The window's status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_status: Option<String>,
    /// When the window settled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_settled_at: Option<String>,
}

impl EmissionRecord {
    /// The status as an operation state.
    pub fn state(&self) -> OperationState {
        OperationState::from_name(&self.status)
    }
}

/// One in-flight emission of this integration.
///
/// Enough to decide what to fetch and when to poll again. It carries no
/// `commitment_index`: it is not known while the emission is unresolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedEmission {
    /// The operation's id.
    #[serde(default)]
    pub operation_id: String,
    /// Its status.
    #[serde(default)]
    pub status: String,
    /// Why it is where it is, when the service says.
    #[serde(default)]
    pub reason_code: Option<String>,
    /// When it last changed.
    #[serde(default)]
    pub updated_at: Option<String>,
    /// When its window is expected to close.
    #[serde(default)]
    pub target_close_by: Option<String>,
    /// When its settlement is expected to be final.
    #[serde(default)]
    pub expected_settled_by: Option<String>,
    /// When it settled.
    #[serde(default)]
    pub settled_at: Option<String>,
    /// How many commitments it carries.
    #[serde(default)]
    pub commitment_count: u64,
}

/// The answer to "what do I still have open?".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedEmissions {
    /// The emissions in flight.
    #[serde(default)]
    pub emissions: Vec<UnresolvedEmission>,
    /// Whether the page hit the service's cap. Never ignore it: a truncated
    /// page read as complete looks like there is nothing left to finish.
    #[serde(default)]
    pub truncated: bool,
}

/// A submission the node gave up delivering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadLetter {
    /// The submission's request id.
    pub request_id: String,
    /// How many deliveries were attempted.
    pub attempts: u64,
    /// When it was first queued, in milliseconds since the epoch.
    pub created_at_ms: u64,
    /// The last delivery error.
    pub last_error: Option<String>,
}

impl UnresolvedEmissions {
    /// Read the answer leniently: a missing or non-list `emissions` is an empty
    /// list, a sparse row keeps its defaults, and `truncated` is true only when
    /// the service says exactly `true`, never inferred.
    pub fn from_value(data: &Value) -> Self {
        let emissions = data
            .get("emissions")
            .and_then(Value::as_array)
            .map(|rows| {
                rows.iter()
                    .map(|row| {
                        let text = |k: &str| row.get(k).and_then(Value::as_str).map(str::to_owned);
                        UnresolvedEmission {
                            operation_id: text("operation_id").unwrap_or_default(),
                            status: text("status").unwrap_or_default(),
                            reason_code: text("reason_code"),
                            updated_at: text("updated_at"),
                            target_close_by: text("target_close_by"),
                            expected_settled_by: text("expected_settled_by"),
                            settled_at: text("settled_at"),
                            commitment_count: row
                                .get("commitment_count")
                                .and_then(Value::as_u64)
                                .unwrap_or(0),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            emissions,
            truncated: data.get("truncated") == Some(&Value::Bool(true)),
        }
    }
}
