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

//! The HTTP client for a CERTCRYPT node, the SDK's only network peer.
//!
//! Three behaviors are easy to get wrong:
//!
//! - **`accepted_for_retry` is not terminal and is never re-submitted.** The
//!   node has taken durable custody and will deliver the set; submitting again
//!   emits twice. Poll instead.
//! - **A retried submit is the same request.** [`NodeClient::issue`] fixes the
//!   `request_id` once and sends the same signed set on every attempt, each with
//!   a fresh authentication proof, so the node and the service deduplicate
//!   whatever arrives twice. When to retry and
//!   when to stop is the [transport-retry policy](crate::retry).
//! - **Waiting is scheduled, not spun.** Settlement waits for a real window to
//!   close, so the client sleeps until the instant the node reported instead of
//!   polling every second for minutes.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use capacity_artifacts::capacity_evidence::CapacityEvidence;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::Serialize;
use serde_json::{json, Value};

use crate::capacity_evidence::{assert_submission_set_within_bound, evidence_digest_hex};
use crate::commitment_inclusion::build_commitment_inclusion_proof;
use crate::random::RandomnessError;
use crate::retry::{
    decide_retry, draw_backoff_ms, RetryDecision, RetryPolicy, TransportOutcome,
    RETRY_AFTER_MAX_MS, RETRY_AFTER_MIN_MS,
};
use crate::wire::{
    parse_activation_response, ActivationRequest, ActivationResult, DeadLetter, EmissionRecord,
    IssueResponse, LooseCommitment, OperationRecord, OperationState, SettlementPreferences,
    SettlementProgress, SettlementWindowEstimate, UnresolvedEmissions,
};

/// How long every request waits for the node.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Margin past a window's close before checking, when the node reports no
/// expected settlement instant: closing is not settling.
pub const WINDOW_SETTLING_MARGIN_MS: u64 = 3_000;
/// Margin past the expected settlement instant before the last scheduled check.
/// It only absorbs clock skew between this host and the operator.
pub const EXPECTED_SETTLED_MARGIN_MS: u64 = 1_000;
/// Interval between checks while the window settles (between the close and
/// the expected settlement instant, starting one interval after the close) and
/// while the settlement waits for irreversibility (`finality_pending`), late
/// or not. The operation can finish at any moment in that span, and most
/// settlements land well before the operator's headroom. This is the interval of
/// every window profile but [`FAST_WINDOW_PROFILES`], and of a profile this
/// SDK does not know.
pub const SETTLING_POLL_MS: u64 = 5_000;
/// The polling interval of [`FAST_WINDOW_PROFILES`], where a few seconds are a
/// large part of the whole wait.
pub const FAST_SETTLING_POLL_MS: u64 = 2_000;
/// The window profiles checked at [`FAST_SETTLING_POLL_MS`].
pub const FAST_WINDOW_PROFILES: &[&str] = &["close_5s", "close_30s"];
/// Most checks scheduled in that span. A span far longer than the usual
/// headroom is polled densely only at its start; the last check at the expected
/// instant stays.
pub const SETTLING_MAX_CHECKS: usize = 30;
/// Each scheduled check is pushed back by a random 0 to this many
/// milliseconds, never earlier, so the operations of one window do not all
/// check at the same instant.
pub const CHECKPOINT_SPREAD_MS: u64 = 1_000;
/// Interval between checks once every scheduled check has run and the
/// operation is still not terminal, for [`LATE_POLL_SPAN_MS`] past the
/// operator's estimate: a settlement that runs a little past the estimate
/// usually lands within seconds of it.
pub const LATE_POLL_MS: u64 = 5_000;
/// How long past the estimate the checks stay at [`LATE_POLL_MS`]; backoff
/// after.
pub const LATE_POLL_SPAN_MS: u64 = 5 * 60_000;
/// Upper bound on one sleep towards a scheduled check, so a mis-set instant
/// cannot park the poller.
pub const SCHEDULED_SLEEP_CAP_MS: u64 = 10 * 60_000;
/// Wall-clock bound of a wait under [`WaitStrategy::Auto`].
pub const DEFAULT_MAX_WAIT_MS: u64 = 15 * 60_000;
/// With no progress callback, a sleep at least this long is logged, because a
/// silent multi-minute sleep reads as a hang.
pub const QUIET_WAIT_WARN_MS: u64 = 10_000;

/// A boxed future, as the injectable transport and clock return.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// `GET` or `POST`.
    pub method: String,
    /// The full URL.
    pub url: String,
    /// Header names and values.
    pub headers: Vec<(String, String)>,
    /// The body, if any.
    pub body: Option<Vec<u8>>,
    /// How long to wait for the answer.
    pub timeout: Duration,
}

/// One HTTP answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// The status.
    pub status: u16,
    /// The body, as text.
    pub body: String,
    /// Header names and values.
    pub headers: Vec<(String, String)>,
}

impl HttpResponse {
    /// A header's value, by case-insensitive name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// No HTTP answer at all: refused, reset or timed out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TransportError(pub String);

/// Sends HTTP requests. The default is [`ReqwestTransport`]; inject another to
/// use a different client or to test without a network.
pub trait Transport: Send + Sync {
    /// Send one request.
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, TransportError>>;
}

/// The default transport, on `reqwest` with rustls.
///
/// It never follows a redirect: a 3xx is handed to the client as the answer,
/// so a submission is never re-sent to another address behind the client's
/// back, and the attempt is reported as one whose outcome is unknown. Point
/// the client at the node's final address.
#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl Default for ReqwestTransport {
    fn default() -> Self {
        // Fails only where `reqwest::Client::new()` fails: the TLS backend
        // cannot be initialised.
        #[allow(clippy::expect_used)]
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("the TLS backend cannot be initialised");
        Self { client }
    }
}

impl ReqwestTransport {
    /// A transport over a new `reqwest` client that does not follow redirects.
    pub fn new() -> Self {
        Self::default()
    }

    /// A transport over a client you configured. Build it with
    /// `redirect(reqwest::redirect::Policy::none())`: a client that follows
    /// redirects can re-send a submission elsewhere and report the outcome of
    /// that second request instead of the first.
    pub fn with_client(client: reqwest::Client) -> Self {
        Self { client }
    }
}

impl Transport for ReqwestTransport {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, TransportError>> {
        Box::pin(async move {
            let method = reqwest::Method::from_bytes(request.method.as_bytes())
                .map_err(|e| TransportError(e.to_string()))?;
            let mut builder = self
                .client
                .request(method, &request.url)
                .timeout(request.timeout);
            for (name, value) in &request.headers {
                builder = builder.header(name, value);
            }
            if let Some(body) = request.body {
                builder = builder.body(body);
            }
            let response = builder
                .send()
                .await
                .map_err(|e| TransportError(e.to_string()))?;
            let status = response.status().as_u16();
            let headers = response
                .headers()
                .iter()
                .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
                .collect();
            let body = response
                .text()
                .await
                .map_err(|e| TransportError(e.to_string()))?;
            Ok(HttpResponse {
                status,
                body,
                headers,
            })
        })
    }
}

/// The time the client's retries and waits run on. Inject one to test or
/// simulate without waiting.
pub trait Clock: Send + Sync {
    /// Milliseconds since the epoch.
    fn now_ms(&self) -> f64;
    /// Sleep this many milliseconds.
    fn sleep(&self, ms: u64) -> BoxFuture<'_, ()>;
    /// A random number in `[0, 1)`, for jitter.
    fn random(&self) -> f64;
}

/// The system clock and `tokio`'s timer.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64() * 1000.0)
    }

    fn sleep(&self, ms: u64) -> BoxFuture<'_, ()> {
        Box::pin(tokio::time::sleep(Duration::from_millis(ms)))
    }

    /// A uniform draw in `[0, 1)` for retry and poll jitter. Jitter only
    /// spreads attempts out, so when the random source cannot be read the draw
    /// is the midpoint, 0.5, and the wait stays within its bounds. This value is
    /// never used for anything that has to be unpredictable.
    fn random(&self) -> f64 {
        let mut bytes = [0u8; 8];
        match crate::random::fill(&mut bytes) {
            Ok(()) => (u64::from_le_bytes(bytes) >> 11) as f64 / (1u64 << 53) as f64,
            Err(_) => 0.5,
        }
    }
}

/// A signer can return its own error type through this object-safe interface.
pub type SignerError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// What authenticates requests on an issuer's behalf. [`crate::Issuer`]
/// implements it.
pub trait RequestSigner: Send + Sync {
    /// The `x-certcrypt-issuer-auth` value for one request, or `None` before
    /// activation. Called for every attempt.
    fn issuer_auth_proof(
        &self,
        method: &str,
        url: &str,
        body: &[u8],
    ) -> Result<Option<String>, crate::SignerError>;
    /// The `x-certcrypt-issuer-read` value for a read over `resource`, or
    /// `None` before activation. Called for every attempt.
    fn read_proof(&self, resource: &str) -> Result<Option<String>, crate::SignerError>;
    /// A read revealed the service's id for a node-local operation.
    fn learn_upstream_id(&self, operation_id: &str, upstream_operation_id: &str);
}

/// A node request failed.
///
/// `code` is the machine-readable reason the node gave, when it gave one: the
/// `error` of a `{error, message}` answer, or the whole-request `state` of an
/// issue response. Two codes deserve a mention:
///
/// - `integration_key_replaced` (HTTP 409, at activation): a newer integration
///   key replaced this one. Configure the latest key and start again.
/// - `integration_not_active` (HTTP 403, on a read): the integration is
///   deactivated, or its new key is not activated yet. Waiting does not change
///   it; emissions accepted earlier still settle.
///
/// `upstream_status` is set on a `submission_failed` the node answered with HTTP
/// 422: the service refused the request with that status, nothing was queued,
/// and sending the same request again gets the same answer.
#[derive(Debug, Clone)]
pub struct NodeError {
    cause: Option<Arc<dyn std::error::Error + Send + Sync>>,
    message: String,
    status: Option<u16>,
    body: Option<String>,
    retry_after_ms: Option<u64>,
    code: Option<String>,
    upstream_status: Option<u16>,
    submission: Option<Box<Submission>>,
}

/// The submission an error belongs to: its id, whether an attempt was sent and
/// whether one may have been accepted.
#[derive(Debug, Clone, Default)]
struct Submission {
    request_id: String,
    sent: bool,
    uncertain: bool,
}

impl NodeError {
    fn signing(error: SignerError) -> Self {
        Self {
            cause: Some(error.into()),
            ..Self::new("request signing failed")
        }
    }

    pub(crate) fn randomness(error: RandomnessError) -> Self {
        Self {
            cause: Some(Arc::new(error)),
            ..Self::new("no request id: the random source is unavailable")
        }
    }

    fn new(message: impl Into<String>) -> Self {
        Self {
            cause: None,
            message: message.into(),
            status: None,
            body: None,
            retry_after_ms: None,
            code: None,
            upstream_status: None,
            submission: None,
        }
    }

    fn http(
        message: impl Into<String>,
        status: Option<u16>,
        body: Option<String>,
        retry_after_ms: Option<u64>,
    ) -> Self {
        let detail = body.as_deref().and_then(node_error_detail);
        Self {
            cause: None,
            message: message.into(),
            status,
            retry_after_ms,
            code: detail.as_ref().map(|d| d.0.clone()),
            upstream_status: detail.and_then(|d| d.2),
            body,
            submission: None,
        }
    }

    /// The definitive refusal of a whole submission, answered on its first
    /// settling attempt: sent, and with a known outcome.
    pub(crate) fn whole_request_refusal(state: &Value, request_id: &str) -> Self {
        Self::http(
            whole_request_failure(state),
            None,
            Some(state.to_string()),
            None,
        )
        .for_submission(Submission {
            request_id: request_id.to_owned(),
            sent: true,
            uncertain: false,
        })
    }

    /// An answer the facade could not turn into handles: sent, and with an
    /// unknown outcome.
    pub(crate) fn untracked(message: String, request_id: &str) -> Self {
        Self::new(message).for_submission(Submission {
            request_id: request_id.to_owned(),
            sent: true,
            uncertain: true,
        })
    }

    fn for_submission(mut self, submission: Submission) -> Self {
        self.submission = Some(Box::new(submission));
        self
    }

    /// The HTTP status, when there was an answer.
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    /// The answer's body, when there was one.
    pub fn body(&self) -> Option<&str> {
        self.body.as_deref()
    }

    /// The wait the node asked for with 503 or 429, in milliseconds.
    pub fn retry_after_ms(&self) -> Option<u64> {
        self.retry_after_ms
    }

    /// The node's machine-readable reason.
    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }

    /// The status the service refused the request with, behind a 422.
    pub fn upstream_status(&self) -> Option<u16> {
        self.upstream_status
    }

    /// The `request_id` a submission carried, once [`NodeClient::issue`] had
    /// fixed it. Submitting the same commitments again under this id lets the
    /// service answer the first submission instead of registering a second one.
    pub fn request_id(&self) -> Option<&str> {
        self.submission.as_ref().map(|s| s.request_id.as_str())
    }

    /// Whether [`NodeClient::issue`] handed at least one attempt to the
    /// transport before failing.
    ///
    /// This is a fact about the transport, not about the outcome: a request
    /// the node refused outright was sent too. See
    /// [`outcome_unknown`](Self::outcome_unknown).
    pub fn request_sent(&self) -> bool {
        self.submission.as_ref().is_some_and(|s| s.sent)
    }

    /// Whether the node may have accepted the submission although
    /// [`NodeClient::issue`] failed.
    ///
    /// `true` once any attempt ended without an answer that settles it: no
    /// answer at all, a redirect, any 5xx (a 503 with `Retry-After` included:
    /// the node can send one after the service accepted the request), or a 2xx
    /// that cannot be read, has a structure the client cannot rely on, names
    /// another request or none, is not final, cannot be mapped to the
    /// commitments, or returns a member without an operation id or two members
    /// with the same one. A refusal
    /// received afterwards, including a refusal of the whole request in a 2xx,
    /// does not settle an earlier attempt. `false` when nothing was sent, or
    /// when every attempt was refused outright (a 4xx).
    ///
    /// When `true`, submit the same commitments again under
    /// [`request_id`](Self::request_id) with the same settlement preferences:
    /// the node answers the first submission instead of registering a second
    /// one. Do not prepare the same material again.
    pub fn outcome_unknown(&self) -> bool {
        self.submission.as_ref().is_some_and(|s| s.uncertain)
    }

    /// A read refusal that waiting cannot change: 404 (the id is wrong) or
    /// `integration_not_active`.
    pub fn is_final_read_error(&self) -> bool {
        self.status == Some(404) || self.code.as_deref() == Some("integration_not_active")
    }
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for NodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause.as_deref().map(|e| e as _)
    }
}

/// `(code, message, upstream_status)` from a node error body: an issue
/// response with a whole-request `state`, or the node's `{error, message}`.
fn node_error_detail(text: &str) -> Option<(String, String, Option<u16>)> {
    let body: Value = serde_json::from_str(text).ok()?;
    let obj = body.as_object()?;
    if let Some(state) = obj.get("state").and_then(Value::as_object) {
        if let Some(name) = state.get("state").and_then(Value::as_str) {
            let message = state
                .get("error")
                .and_then(Value::as_str)
                .or_else(|| state.get("message").and_then(Value::as_str))
                .unwrap_or("");
            let upstream = state
                .get("upstream_status")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok());
            return Some((name.to_owned(), message.to_owned(), upstream));
        }
    }
    let code = obj.get("error").and_then(Value::as_str)?;
    let message = obj.get("message").and_then(Value::as_str).unwrap_or("");
    Some((code.to_owned(), message.to_owned(), None))
}

/// ` — <code>[ (upstream HTTP <n>)]: <message>`, when the body names a reason.
fn describe_state(text: &str) -> String {
    match node_error_detail(text) {
        None => String::new(),
        Some((code, message, upstream)) => {
            let up = upstream
                .map(|u| format!(" (upstream HTTP {u})"))
                .unwrap_or_default();
            let msg = if message.is_empty() {
                String::new()
            } else {
                format!(": {message}")
            };
            format!(" — {code}{up}{msg}")
        }
    }
}

/// Half up, as the seconds a message reports are rounded in every SDK.
fn round_half_up(x: f64) -> i64 {
    (x + 0.5).floor() as i64
}

/// States after which a submit is not sent again. `accepted_for_retry` is here
/// on purpose: the node holds the set and will deliver it.
fn is_final_submit_state(name: &str) -> bool {
    matches!(
        name,
        "independent_ready"
            | "accepted"
            | "accepted_for_retry"
            | "rejected"
            | "expired"
            | "insufficient_capacity"
            | "replay_detected"
            | "pre_evaluation_rejected"
    )
}

/// Whether a failed attempt's answer settles it: only a refusal (a 4xx) does.
/// No answer, a redirect, any 5xx and an unusable 2xx leave the attempt
/// possibly accepted. A 503 with `Retry-After` is waited out and retried, but
/// it does not settle the attempt: the node can answer it after the service
/// has accepted the request, when it cannot record that outcome.
fn settles_attempt(outcome: &TransportOutcome) -> bool {
    match outcome {
        TransportOutcome::Transport => false,
        TransportOutcome::Http { status, .. } => (400..500).contains(status),
    }
}

/// The top-level states with which a node answers for the whole request.
const WHOLE_REQUEST_STATES: [&str; 4] = [
    "pre_evaluation_rejected",
    "insufficient_capacity",
    "rejected",
    "submission_failed",
];

/// Whether a 2xx issue answer has the structure the client relies on: the
/// `request_id` this client sent; an array of member objects (or none, or
/// null), each with an integer `commitment_index`, a `state` object naming its
/// state with an `upstream_operation_id` that is a string when present, and an
/// `operation_id` that is a string when present, not blank and not shared with
/// another member; a `submission_set_id` that is a string when present; and a
/// top-level `state`, when present, that is an object naming a whole-request
/// outcome ([`WHOLE_REQUEST_STATES`]): a state that says the request was
/// accepted, with no member to track, does not settle the attempt.
fn issue_answer_is_well_formed(data: &Value, request_id: &str) -> bool {
    let names_a_state = |state: &Value| {
        state
            .get("state")
            .and_then(Value::as_str)
            .is_some_and(|name| !name.is_empty())
    };
    let member_is_well_formed = |member: &Value| {
        member.is_object()
            && member
                .get("commitment_index")
                .and_then(Value::as_u64)
                .is_some()
            && member
                .get("state")
                .is_some_and(|state| state.is_object() && names_a_state(state))
            && member
                .get("state")
                .and_then(|state| state.get("upstream_operation_id"))
                .is_none_or(|id| id.is_null() || id.is_string())
            && member.get("operation_id").is_none_or(|id| {
                id.is_null()
                    || id
                        .as_str()
                        // Empty means none; a blank id (only ASCII spaces, tabs
                        // and line breaks) names no operation either.
                        .is_some_and(|id| {
                            id.is_empty()
                                || !id.chars().all(|c| {
                                    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
                                })
                        })
            })
    };
    // The node assigns one operation per member: two members naming the same
    // operation cannot both be tracked.
    let operation_ids_distinct = |members: &[Value]| {
        let mut seen = std::collections::HashSet::new();
        members
            .iter()
            .filter_map(|m| m.get("operation_id").and_then(Value::as_str))
            .filter(|id| !id.is_empty())
            .all(|id| seen.insert(id))
    };
    let results_ok = match data.get("results") {
        None | Some(Value::Null) => true,
        Some(Value::Array(members)) => {
            members.iter().all(member_is_well_formed) && operation_ids_distinct(members)
        }
        Some(_) => false,
    };
    // An answer naming another request, or none, cannot be mapped onto the
    // commitments this request sent.
    let names_this_request = data.get("request_id").and_then(Value::as_str) == Some(request_id);
    let set_id_ok = data
        .get("submission_set_id")
        .is_none_or(|id| id.is_null() || id.is_string());
    let state_ok = match data.get("state") {
        None | Some(Value::Null) => true,
        Some(state) => {
            state.is_object()
                && names_a_state(state)
                && WHOLE_REQUEST_STATES.contains(&crate::wire::state_name(state))
        }
    };
    names_this_request && set_id_ok && results_ok && state_ok
}

/// `submit failed: <state>[ — <error>]`, the message of a whole-request outcome.
pub(crate) fn whole_request_failure(state: &Value) -> String {
    let detail = state
        .get("error")
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty())
        .map(|d| format!(" — {d}"))
        .unwrap_or_default();
    format!("submit failed: {}{detail}", crate::wire::state_name(state))
}

fn is_response_final(response: &IssueResponse) -> bool {
    if let Some(state) = &response.state {
        let name = crate::wire::state_name(state);
        return name != "submission_failed" && is_final_submit_state(name);
    }
    !response.results.is_empty()
        && response
            .results
            .iter()
            .all(|m| is_final_submit_state(crate::wire::state_name(&m.state)))
}

const ULID_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A ULID: 10 time and 16 random Crockford base32 characters. The idempotency
/// key a submit fixes once and sends on every retry.
///
/// # Errors
///
/// [`RandomnessError`] when the random source cannot be read. No id is
/// substituted: two submits must never share one by accident.
pub fn new_request_id() -> Result<String, RandomnessError> {
    let mut ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let mut time = [0u8; 10];
    for slot in time.iter_mut().rev() {
        *slot = ULID_ALPHABET[(ts % 32) as usize];
        ts /= 32;
    }
    let mut random = [0u8; 16];
    crate::random::fill(&mut random)?;
    Ok(time
        .iter()
        .copied()
        .chain(random.iter().map(|b| ULID_ALPHABET[(b % 32) as usize]))
        .map(char::from)
        .collect())
}

/// Everything but the RFC 3986 unreserved marks.
const QUERY_VALUE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
/// A path segment: unreserved marks and `!*'()` stay as they are.
const PATH_SEGMENT: &AsciiSet = &QUERY_VALUE
    .remove(b'!')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

/// How a wait schedules its checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitStrategy {
    /// Sleep until the instant the node reported for the window and check on
    /// arrival; without one, exponential backoff. Bounded by wall clock.
    Auto,
    /// A check every `interval_ms`, at most `max_attempts` checks.
    Fixed,
}

/// What a wait reports before each sleep.
#[derive(Debug, Clone, PartialEq)]
pub struct WaitProgress {
    /// The check number, from 1.
    pub attempt: u32,
    /// The node's last reported state.
    pub node_state: String,
    /// How long this tick sleeps before the next check, in milliseconds.
    pub next_check_in_ms: u64,
    /// Time since the wait began, in milliseconds.
    pub elapsed_ms: u64,
    /// The operator's estimate has passed and the operation is still not
    /// terminal: it is taking longer than estimated. The estimate is not a
    /// deadline, and passing it changes nothing about the operation itself.
    /// The poller keeps checking every 5 s for 5 minutes past it, then backs
    /// off.
    pub past_estimate: bool,
    /// The window the node expects to settle in.
    pub window: Option<SettlementWindowEstimate>,
    /// A line describing what the wait is doing and why.
    pub message: String,
    /// How far the settlement has come, when the operator said. Advisory.
    pub settlement: Option<SettlementProgress>,
}

/// A progress callback.
pub type ProgressCallback = Arc<dyn Fn(&WaitProgress) + Send + Sync>;

/// How long and how often to wait for an operation.
///
/// With neither `interval_ms` nor `max_attempts` the strategy is
/// [`WaitStrategy::Auto`]: unlimited checks, bounded by `max_wait_ms` (15
/// minutes by default), backoff from 1 s capped at 30 s when the node reports
/// no window. With either, it is [`WaitStrategy::Fixed`]: a check every
/// `interval_ms` (1 s), at most `max_attempts` (60), no wall-clock bound unless
/// `max_wait_ms` is set. An explicit `strategy` wins.
#[derive(Clone, Default)]
pub struct WaitOptions {
    /// The schedule; inferred when absent.
    pub strategy: Option<WaitStrategy>,
    /// The fixed interval, in milliseconds.
    pub interval_ms: Option<u64>,
    /// The maximum number of checks.
    pub max_attempts: Option<u32>,
    /// The wall-clock bound, in milliseconds.
    pub max_wait_ms: Option<u64>,
    /// The first backoff, in milliseconds.
    pub backoff_base_ms: Option<u64>,
    /// The backoff cap, in milliseconds.
    pub backoff_cap_ms: Option<u64>,
    /// Called before each sleep. A panic in it never breaks the wait.
    pub on_progress: Option<ProgressCallback>,
}

impl fmt::Debug for WaitOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WaitOptions")
            .field("strategy", &self.strategy)
            .field("interval_ms", &self.interval_ms)
            .field("max_attempts", &self.max_attempts)
            .field("max_wait_ms", &self.max_wait_ms)
            .field("backoff_base_ms", &self.backoff_base_ms)
            .field("backoff_cap_ms", &self.backoff_cap_ms)
            .field("on_progress", &self.on_progress.is_some())
            .finish()
    }
}

/// An RFC 3339 instant in milliseconds since the epoch, or `None` when it is
/// not one. Fractional seconds and any offset are accepted; no offset is not
/// an instant.
fn parse_instant_ms(value: &str) -> Option<f64> {
    chrono::DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|t| t.timestamp_millis() as f64)
}

/// The polling interval of a window profile: [`FAST_SETTLING_POLL_MS`] for
/// [`FAST_WINDOW_PROFILES`], [`SETTLING_POLL_MS`] for every other profile.
fn settling_poll_ms(window_profile: Option<&str>) -> u64 {
    match window_profile {
        Some(profile) if FAST_WINDOW_PROFILES.contains(&profile) => FAST_SETTLING_POLL_MS,
        _ => SETTLING_POLL_MS,
    }
}

/// The checks a wait schedules for a window, in order, and the instant after
/// which a still-pending operation is past the estimate.
///
/// With an expected settlement instant E and a close T: checks at T + P and
/// every P after it while before E (at most 30), then one at E + 1 s, where P
/// is the window's polling interval ([`settling_poll_ms`]); past the estimate
/// after E. With only T: a check at T + 3 s; past the estimate after T. With
/// only E: a check at E + 1 s.
fn window_checkpoints(window: Option<&SettlementWindowEstimate>) -> (Vec<f64>, Option<f64>) {
    let Some(window) = window else {
        return (vec![], None);
    };
    let target = window.target_close_by.as_deref().and_then(parse_instant_ms);
    let expected = window
        .expected_settled_by
        .as_deref()
        .and_then(parse_instant_ms);
    if let Some(expected) = expected {
        let due = target.map_or(expected, |t| expected.max(t));
        let mut checkpoints = Vec::new();
        if let Some(target) = target {
            let pace = settling_poll_ms(Some(&window.window_profile)) as f64;
            let mut at = target + pace;
            while at < due && checkpoints.len() < SETTLING_MAX_CHECKS {
                checkpoints.push(at);
                at += pace;
            }
        }
        checkpoints.push(due + EXPECTED_SETTLED_MARGIN_MS as f64);
        return (checkpoints, Some(due));
    }
    if let Some(target) = target {
        return (
            vec![target + WINDOW_SETTLING_MARGIN_MS as f64],
            Some(target),
        );
    }
    (vec![], None)
}

/// Whether the instant a wait is scheduled on has passed: the expected
/// settlement instant when reported, else the close. No margin is added.
pub fn is_past_settlement_estimate(window: Option<&SettlementWindowEstimate>, now_ms: f64) -> bool {
    window_checkpoints(window).1.is_some_and(|due| now_ms > due)
}

/// Waits in one client whose emissions belong to the same submission set share
/// that set's upstream operation, and the node answers each of their reads from
/// the same upstream state. They are coalesced: at each check one waiter reads
/// (the leader) and the others reuse what it saw, as long as nothing changed.
/// When the upstream state moves (a new state, a new settlement phase or a new
/// window estimate), each waiter reads its own record once, so every caller
/// still gets its own record and proof. If the leader's read fails, or its
/// wait is dropped, another waiter reads in its place; if that read fails too,
/// each waiter reads for itself for that check. Each waiter keeps its own
/// schedule, bounds and progress reports.
///
/// A waiter reuses only an observation taken after its own previous check and
/// no longer ago than this; otherwise it reads.
const SHARED_OBSERVATION_MAX_AGE_MS: f64 = 2_000.0;

/// After this many failed shared reads in one check, a waiter reads alone.
const SHARED_READ_FAILURES_BEFORE_READING_ALONE: u32 = 2;

/// What a waiter compares to decide whether another member's read applies to
/// it: the state, the settlement phase and the window estimate.
type ObservationSignature = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn observation_signature(record: &OperationRecord) -> ObservationSignature {
    let window = record.settlement_window.as_ref();
    (
        record.state().to_string(),
        record.settlement_progress.as_ref().map(|p| p.phase.clone()),
        window.map(|w| w.window_profile.clone()),
        window.and_then(|w| w.target_close_by.clone()),
        window.and_then(|w| w.expected_settled_by.clone()),
    )
}

/// The upstream operation a non-terminal record belongs to, when it names one.
fn upstream_key_of(record: &OperationRecord) -> Option<String> {
    if record.state().is_terminal() {
        return None;
    }
    record
        .state
        .get("upstream_operation_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// One shared read in flight: `None` until it ends, then whether it succeeded.
type PollRound = Arc<tokio::sync::watch::Sender<Option<bool>>>;

/// The waits of one client on members of one upstream operation.
#[derive(Default)]
struct PollGroup {
    waiters: usize,
    /// The last record any of them read: when, and what it said.
    latest: Option<(f64, ObservationSignature)>,
    round: Option<PollRound>,
}

fn lock_groups(
    groups: &Mutex<HashMap<String, PollGroup>>,
) -> MutexGuard<'_, HashMap<String, PollGroup>> {
    groups
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One wait's place in the coalescing; leaves its group when dropped.
struct PollWaiter<'a> {
    groups: &'a Mutex<HashMap<String, PollGroup>>,
    key: Option<String>,
    /// When this wait last checked.
    checked_at: f64,
}

impl PollWaiter<'_> {
    /// Move into the group of `key`, or out of every group for `None`.
    fn join(&mut self, key: Option<String>) {
        if self.key == key {
            return;
        }
        let mut groups = lock_groups(self.groups);
        Self::leave_locked(&mut groups, self.key.take());
        if let Some(key) = key {
            groups.entry(key.clone()).or_default().waiters += 1;
            self.key = Some(key);
        }
    }

    fn leave_locked(groups: &mut HashMap<String, PollGroup>, key: Option<String>) {
        let Some(key) = key else { return };
        if let Some(group) = groups.get_mut(&key) {
            group.waiters = group.waiters.saturating_sub(1);
            if group.waiters == 0 {
                groups.remove(&key);
            }
        }
    }
}

impl Drop for PollWaiter<'_> {
    fn drop(&mut self) {
        if self.key.is_some() {
            let mut groups = lock_groups(self.groups);
            Self::leave_locked(&mut groups, self.key.take());
        }
    }
}

/// The leader of one shared read. Ends the round when dropped, also when the
/// leading wait is dropped mid-read, so its followers never wait on a read
/// nobody will finish.
struct RoundLead<'a> {
    groups: &'a Mutex<HashMap<String, PollGroup>>,
    key: String,
    round: PollRound,
    ok: bool,
}

impl Drop for RoundLead<'_> {
    fn drop(&mut self) {
        {
            let mut groups = lock_groups(self.groups);
            if let Some(group) = groups.get_mut(&self.key) {
                if group
                    .round
                    .as_ref()
                    .is_some_and(|r| Arc::ptr_eq(r, &self.round))
                {
                    group.round = None;
                }
            }
        }
        self.round.send_replace(Some(self.ok));
    }
}

/// How long to sleep before the next check, and whether the operation is
/// past the operator's estimate. A pure function: the scheduling decision is pinned here rather
/// than through a live poll loop. `settlement` is the operator's last reported
/// progress, when there is one.
pub fn next_poll_delay_ms(
    attempt: u32,
    now_ms: f64,
    window: Option<&SettlementWindowEstimate>,
    settlement: Option<&SettlementProgress>,
    backoff_base_ms: u64,
    backoff_cap_ms: u64,
    random: f64,
) -> (u64, bool) {
    let backoff = || {
        1u64.checked_shl(attempt.saturating_sub(1))
            .map_or(u64::MAX, |f| backoff_base_ms.saturating_mul(f))
            .min(backoff_cap_ms)
    };
    let spread = (random.clamp(0.0, 1.0) * CHECKPOINT_SPREAD_MS as f64).floor();
    if settlement.is_some_and(|s| s.phase == "finality_pending") {
        // Settled, waiting for irreversibility: nothing left to schedule around.
        let pace = settling_poll_ms(window.map(|w| w.window_profile.as_str()));
        return (
            pace + spread as u64,
            is_past_settlement_estimate(window, now_ms),
        );
    }
    let (checkpoints, due) = window_checkpoints(window);
    if checkpoints.is_empty() {
        return (backoff(), false);
    }
    match checkpoints.iter().find(|p| **p > now_ms) {
        Some(upcoming) => {
            let cap = SCHEDULED_SLEEP_CAP_MS.max(backoff_cap_ms) as f64;
            ((upcoming - now_ms + spread).min(cap) as u64, false)
        }
        // Every scheduled check has run and the operation is still pending:
        // it is taking longer than the estimate. A short interval for a while,
        // since a settlement a little past the estimate lands within seconds
        // of it; then the backoff.
        None => match due {
            Some(due) if now_ms - due <= LATE_POLL_SPAN_MS as f64 => {
                ((LATE_POLL_MS + spread as u64).min(backoff_cap_ms), true)
            }
            _ => (backoff(), true),
        },
    }
}

fn describe_wait(
    node_state: &str,
    elapsed_ms: f64,
    next_check_in_ms: u64,
    past_estimate: bool,
    window: Option<&SettlementWindowEstimate>,
    settlement: Option<&SettlementProgress>,
) -> String {
    let secs = |ms: f64| format!("{}s", round_half_up(ms / 1000.0).max(1));
    let head = format!("still {node_state} after {}", secs(elapsed_ms));
    let next = secs(next_check_in_ms as f64);
    if let Some(s) = settlement.filter(|s| s.phase == "finality_pending") {
        let pct = s
            .progress_ppm
            .map(|ppm| format!(" (~{}%)", ppm / 10_000))
            .unwrap_or_default();
        return format!("{head} — settled, waiting for irreversibility{pct}; next check in {next}");
    }
    let Some(w) = window else {
        return format!("{head} — no window estimate from the node; next check in {next}");
    };
    let profile = &w.window_profile;
    if let (true, Some(expected)) = (past_estimate, &w.expected_settled_by) {
        return format!(
            "{head} — taking longer than the operator's estimate ({expected}, window \
             {profile}); next check in {next}"
        );
    }
    if let Some(expected) = &w.expected_settled_by {
        let close = w
            .target_close_by
            .as_ref()
            .map(|t| format!(" to close (~{t})"))
            .unwrap_or_default();
        return format!(
            "{head} — waiting for settlement window {profile}{close}, settlement estimated by \
             ~{expected}; next check in {next}"
        );
    }
    if let (true, Some(target)) = (past_estimate, &w.target_close_by) {
        return format!(
            "{head} — taking longer than the estimated close of window {profile} ({target}); \
             next check in {next}"
        );
    }
    if let Some(target) = &w.target_close_by {
        return format!(
            "{head} — waiting for settlement window {profile} to close (~{target}); next check \
             in {next}"
        );
    }
    format!("{head} — window {profile} assigned, no close estimate yet; next check in {next}")
}

/// What an offline verifier evaluates the package under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct VerificationContext {
    /// The rules domain.
    pub rules_version: String,
    /// The system.
    pub system_id: String,
}

/// Builds a [`NodeClient`].
pub struct NodeClientBuilder {
    base_url: String,
    retry: RetryPolicy,
    transport: Option<Arc<dyn Transport>>,
    clock: Option<Arc<dyn Clock>>,
    signer: Option<Arc<dyn RequestSigner>>,
}

impl fmt::Debug for NodeClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeClientBuilder")
            .field("base_url", &self.base_url)
            .field("retry", &self.retry)
            .finish_non_exhaustive()
    }
}

impl NodeClientBuilder {
    /// The retry policy. [`crate::retry::RETRY_DEFAULTS`] by default.
    pub fn retry_policy(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// The transport. [`ReqwestTransport`] by default.
    pub fn transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// The clock. [`SystemClock`] by default.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// What authenticates requests. [`crate::Certcrypt`] sets its issuer.
    pub fn signer(mut self, signer: Arc<dyn RequestSigner>) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Build the client.
    pub fn build(self) -> NodeClient {
        let mut retry = self.retry;
        retry.max_attempts = retry.max_attempts.map(|n| n.max(1));
        NodeClient {
            base_url: self.base_url.trim_end_matches('/').to_owned(),
            retry,
            transport: self
                .transport
                .unwrap_or_else(|| Arc::new(ReqwestTransport::new())),
            clock: self.clock.unwrap_or_else(|| Arc::new(SystemClock)),
            signer: RwLock::new(self.signer),
            poll_groups: Mutex::new(HashMap::new()),
        }
    }
}

/// Talks to one CERTCRYPT node.
///
/// Idempotent requests and submits are retried under the
/// [transport-retry policy](crate::retry), which ends on time, not on a count
/// of quick failures. Every attempt carries a fresh issuer proof: the node
/// accepts a challenge once.
pub struct NodeClient {
    base_url: String,
    retry: RetryPolicy,
    transport: Arc<dyn Transport>,
    clock: Arc<dyn Clock>,
    signer: RwLock<Option<Arc<dyn RequestSigner>>>,
    /// Coalesced waits, by upstream operation id.
    poll_groups: Mutex<HashMap<String, PollGroup>>,
}

impl fmt::Debug for NodeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeClient")
            .field("base_url", &self.base_url)
            .field("retry", &self.retry)
            .finish_non_exhaustive()
    }
}

impl NodeClient {
    /// A client for the node at `base_url`, everything else by default.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::builder(base_url).build()
    }

    /// Start building a client for the node at `base_url`.
    pub fn builder(base_url: impl Into<String>) -> NodeClientBuilder {
        NodeClientBuilder {
            base_url: base_url.into(),
            retry: RetryPolicy::default(),
            transport: None,
            clock: None,
            signer: None,
        }
    }

    /// The node's base URL, without a trailing slash.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The time on the client's clock, in milliseconds since the epoch.
    pub(crate) fn now_ms(&self) -> f64 {
        self.clock.now_ms()
    }

    /// The retry policy.
    pub fn retry_policy(&self) -> RetryPolicy {
        self.retry
    }

    /// Set the signer when the client has none. A signer already set is kept.
    pub fn bind_signer(&self, signer: Arc<dyn RequestSigner>) {
        let mut slot = self
            .signer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.is_none() {
            *slot = Some(signer);
        }
    }

    fn signer(&self) -> Option<Arc<dyn RequestSigner>> {
        self.signer
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn headers(
        &self,
        method: &str,
        url: &str,
        body: Option<&[u8]>,
        read_resource: Option<&str>,
    ) -> Result<Vec<(String, String)>, NodeError> {
        let mut headers = Vec::new();
        if let Some(signer) = self.signer() {
            if let Some(resource) = read_resource {
                if let Some(proof) = signer.read_proof(resource).map_err(NodeError::signing)? {
                    headers.push(("x-certcrypt-issuer-read".into(), proof));
                }
            }
            if let Some(proof) = signer
                .issuer_auth_proof(method, url, body.unwrap_or_default())
                .map_err(NodeError::signing)?
            {
                headers.push(("x-certcrypt-issuer-auth".into(), proof));
            }
        }
        if body.is_some() {
            headers.push(("content-type".into(), "application/json".into()));
        }
        Ok(headers)
    }

    fn signed_request(
        &self,
        method: &str,
        url: &str,
        body: Option<&[u8]>,
        read_resource: Option<&str>,
    ) -> Result<HttpRequest, NodeError> {
        Ok(HttpRequest {
            method: method.into(),
            url: url.into(),
            headers: self.headers(method, url, body, read_resource)?,
            body: body.map(<[u8]>::to_vec),
            timeout: REQUEST_TIMEOUT,
        })
    }

    fn retry_after(response: &HttpResponse) -> (Option<String>, Option<u64>) {
        let raw = response.header("retry-after").map(str::to_owned);
        let honored = matches!(response.status, 503 | 429);
        let ms = if honored {
            crate::retry::parse_retry_after(raw.as_deref())
        } else {
            None
        };
        (raw, ms)
    }

    /// Apply the policy to one failure: hand it back, or sleep before the next
    /// attempt. Returns whether the failure spent an attempt.
    async fn settle_failure(
        &self,
        last: NodeError,
        outcome: TransportOutcome,
        counted: u32,
        started: f64,
    ) -> Result<bool, NodeError> {
        let elapsed = (self.clock.now_ms() - started).max(0.0) as u64;
        match decide_retry(&self.retry, &outcome, counted, elapsed) {
            RetryDecision::Return => Err(last),
            RetryDecision::GiveUp => {
                let waited = round_half_up((self.clock.now_ms() - started) / 1000.0);
                Err(NodeError {
                    message: format!(
                        "{last} — gave up after {waited}s and {} attempt(s)",
                        counted + 1
                    ),
                    ..last
                })
            }
            RetryDecision::Backoff { wait_ms_max } => {
                let wait = draw_backoff_ms(wait_ms_max, self.clock.random());
                self.clock.sleep(wait).await;
                Ok(true)
            }
            RetryDecision::WaitAsAsked { wait_ms } => {
                self.clock.sleep(wait_ms).await;
                Ok(false)
            }
        }
    }

    /// One request; an idempotent one is retried under the policy. Returns the
    /// parsed JSON body, `None` for an empty one.
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        read_resource: Option<&str>,
        idempotent: bool,
    ) -> Result<Option<Value>, NodeError> {
        let url = format!("{}{path}", self.base_url);
        let payload = body.map(|b| b.to_string().into_bytes());
        let started = self.clock.now_ms();
        let mut counted = 0u32;
        loop {
            let (last, outcome) = match self
                .transport
                .send(self.signed_request(method, &url, payload.as_deref(), read_resource)?)
                .await
            {
                Err(e) => (
                    NodeError::new(format!("{method} {path} failed: {e}")),
                    TransportOutcome::Transport,
                ),
                Ok(response) if (200..300).contains(&response.status) => {
                    if response.body.is_empty() {
                        return Ok(None);
                    }
                    return serde_json::from_str(&response.body).map(Some).map_err(|_| {
                        NodeError::http(
                            format!("{method} {path} returned a body that is not JSON"),
                            Some(response.status),
                            Some(response.body),
                            None,
                        )
                    });
                }
                Ok(response) => {
                    let (raw, ms) = Self::retry_after(&response);
                    (
                        NodeError::http(
                            format!("{method} {path} failed with HTTP {}", response.status),
                            Some(response.status),
                            Some(response.body.clone()),
                            ms,
                        ),
                        TransportOutcome::Http {
                            status: response.status,
                            retry_after: raw,
                        },
                    )
                }
            };
            if !idempotent {
                return Err(last);
            }
            if self.settle_failure(last, outcome, counted, started).await? {
                counted += 1;
            }
        }
    }

    /// Whether the node answers `/health` with a 2xx. One request, never
    /// retried, never an error: a liveness probe that waited out a restart
    /// would report the node alive minutes late.
    pub async fn health(&self) -> bool {
        let url = format!("{}/health", self.base_url);
        match self
            .transport
            .send(HttpRequest {
                method: "GET".into(),
                url,
                headers: vec![],
                body: None,
                timeout: REQUEST_TIMEOUT,
            })
            .await
        {
            Ok(response) => (200..300).contains(&response.status),
            Err(_) => false,
        }
    }

    /// Activate an integration by redeeming its key.
    ///
    /// Sent once, never retried: a failed activation is a refusal to act on
    /// (`integration_key_replaced`, `key_set_root_already_bound`, an expired
    /// key), not a transient to wait out. A successful answer is read
    /// fail-closed with [`parse_activation_response`].
    pub async fn activate(
        &self,
        request: &ActivationRequest,
    ) -> Result<ActivationResult, NodeError> {
        let url = format!("{}/v1/activate", self.base_url);
        let payload = serde_json::to_vec(request)
            .map_err(|e| NodeError::new(format!("activate failed: {e}")))?;
        let response = self
            .transport
            .send(self.signed_request("POST", &url, Some(&payload), None)?)
            .await
            .map_err(|e| NodeError::new(format!("POST /v1/activate failed: {e}")))?;
        if response.status >= 400 {
            let (_, ms) = Self::retry_after(&response);
            return Err(NodeError::http(
                format!(
                    "activate failed: HTTP {}{}",
                    response.status,
                    describe_state(&response.body)
                ),
                Some(response.status),
                Some(response.body),
                ms,
            ));
        }
        parse_activation_response(response.body.as_bytes()).map_err(|e| NodeError {
            body: Some(response.body.clone()),
            ..NodeError::new(e.to_string())
        })
    }

    /// Submit one to 64 commitments; the node assembles the submission set.
    ///
    /// Transient failures (no answer, 5xx, a node restarting, a
    /// `submission_failed` it reports) are retried. Every attempt carries the
    /// same commitments and the same `request_id`, so the service deduplicates;
    /// the commitments are never signed again, and only the request's
    /// authentication proof is minted afresh for each attempt. Final answers,
    /// `accepted_for_retry` included, return at once; a 4xx other than 408, 425
    /// and 429 is an error at once.
    ///
    /// Without a `request_id`, or with an empty one, a new one is generated.
    /// An error carries the `request_id` once it is fixed, and
    /// [`NodeError::request_sent`] says whether any attempt was sent.
    pub async fn issue(
        &self,
        commitments: &[LooseCommitment],
        request_id: Option<&str>,
        settlement_preferences: Option<&SettlementPreferences>,
    ) -> Result<IssueResponse, NodeError> {
        if commitments.is_empty() {
            return Err(NodeError::new("issue requires at least one commitment"));
        }
        assert_submission_set_within_bound(commitments.len())
            .map_err(|e| NodeError::new(e.to_string()))?;
        // An empty id names no request: one is generated, as when none is given.
        let request_id = match request_id.filter(|id| !id.is_empty()) {
            Some(id) => id.to_owned(),
            None => new_request_id().map_err(NodeError::randomness)?,
        };
        let mut body = json!({
            "commitments": commitments,
            // Fixed once and sent on every retry: the service deduplicates on it.
            "request_id": request_id,
        });
        if let Some(prefs) = settlement_preferences {
            body["settlement_preferences"] = json!(prefs);
        }
        let url = format!("{}/v1/issue", self.base_url);
        let payload = body.to_string().into_bytes();
        let mut progress = Submission::default();
        let outcome = self
            .issue_attempts(
                &url,
                &payload,
                &request_id,
                commitments.len(),
                &mut progress,
            )
            .await;
        outcome.map_err(|e| {
            e.for_submission(Submission {
                request_id,
                ..progress
            })
        })
    }

    /// The attempts of one submission, recording in `progress` whether one was
    /// sent and whether one may have been accepted.
    async fn issue_attempts(
        &self,
        url: &str,
        payload: &[u8],
        request_id: &str,
        members: usize,
        progress: &mut Submission,
    ) -> Result<IssueResponse, NodeError> {
        let started = self.clock.now_ms();
        let mut counted = 0u32;
        loop {
            let request = self.signed_request("POST", url, Some(payload), None)?;
            // Uncertain from the moment it is handed over, until an answer
            // settles this attempt.
            let settled_before = progress.uncertain;
            progress.sent = true;
            progress.uncertain = true;
            let (last, outcome) = match self.transport.send(request).await {
                Err(e) => (
                    NodeError::new(format!("issue failed: {e}")),
                    TransportOutcome::Transport,
                ),
                Ok(response) if (200..300).contains(&response.status) => {
                    let data: Option<Value> = serde_json::from_str(&response.body)
                        .ok()
                        .filter(Value::is_object);
                    match data {
                        None => (
                            NodeError::http(
                                "issue failed: unparseable node response",
                                Some(response.status),
                                Some(response.body),
                                None,
                            ),
                            TransportOutcome::Transport,
                        ),
                        Some(data) => {
                            // An answer whose structure cannot be read reliably
                            // settles nothing: the node may have accepted the
                            // request. It is not retried.
                            let unusable = |message: &str| {
                                NodeError::http(
                                    message.to_owned(),
                                    Some(response.status),
                                    Some(response.body.clone()),
                                    None,
                                )
                            };
                            if !issue_answer_is_well_formed(&data, request_id) {
                                return Err(unusable("issue failed: malformed node response"));
                            }
                            let parsed: IssueResponse = serde_json::from_value(data.clone())
                                .map_err(|_| unusable("issue failed: malformed node response"))?;
                            parsed
                                .check_indices(members)
                                .map_err(|_| unusable("invalid commitment_index mapping"))?;
                            if is_response_final(&parsed) {
                                // A final member without an operation id cannot
                                // be tracked, though the node may have accepted it.
                                if parsed.results.iter().any(|m| m.operation_id.is_empty()) {
                                    return Err(unusable(
                                        "issue failed: a member came back without an operation_id",
                                    ));
                                }
                                // A refusal of the whole request settles this
                                // attempt only: an earlier attempt whose outcome
                                // is unknown stays unknown.
                                if settled_before && parsed.results.is_empty() {
                                    if let Some(state) = &parsed.state {
                                        return Err(unusable(&whole_request_failure(state)));
                                    }
                                }
                                return Ok(parsed);
                            }
                            let shown = data
                                .get("state")
                                .filter(|s| !s.is_null())
                                .or_else(|| data.get("results"))
                                .cloned()
                                .unwrap_or(Value::Null);
                            (
                                NodeError::http(
                                    format!("issue not final (retryable): {shown}"),
                                    Some(response.status),
                                    Some(response.body),
                                    None,
                                ),
                                TransportOutcome::Transport,
                            )
                        }
                    }
                }
                Ok(response) => {
                    let (raw, ms) = Self::retry_after(&response);
                    (
                        NodeError::http(
                            format!(
                                "issue failed: HTTP {}{}",
                                response.status,
                                describe_state(&response.body)
                            ),
                            Some(response.status),
                            Some(response.body.clone()),
                            ms,
                        ),
                        TransportOutcome::Http {
                            status: response.status,
                            retry_after: raw,
                        },
                    )
                }
            };
            if settles_attempt(&outcome) {
                progress.uncertain = settled_before;
            }
            if self.settle_failure(last, outcome, counted, started).await? {
                counted += 1;
            }
        }
    }

    /// This integration's submissions the node gave up delivering. Empty is
    /// the healthy answer. Delivery metadata only, never the stored set.
    pub async fn list_dead_letters(&self) -> Result<Vec<DeadLetter>, NodeError> {
        let body = self
            .request("GET", "/v1/outbox/dead", None, None, true)
            .await?
            .unwrap_or(Value::Null);
        Ok(body
            .get("dead")
            .and_then(Value::as_array)
            .map(|rows| {
                rows.iter()
                    .map(|d| DeadLetter {
                        request_id: match d.get("request_id") {
                            Some(Value::String(s)) => s.clone(),
                            Some(Value::Null) | None => String::new(),
                            Some(other) => other.to_string(),
                        },
                        attempts: d.get("attempts").and_then(Value::as_u64).unwrap_or(0),
                        created_at_ms: d.get("created_at_ms").and_then(Value::as_u64).unwrap_or(0),
                        last_error: d
                            .get("last_error")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Put one dead-lettered submission back in the node's delivery queue,
    /// once whatever refused it is fixed. The node resends the same signed set
    /// under the same `request_id`.
    pub async fn redrive_dead_letter(&self, request_id: &str) -> Result<(), NodeError> {
        let segment = utf8_percent_encode(request_id, PATH_SEGMENT);
        self.request(
            "POST",
            &format!("/v1/outbox/dead/{segment}/redrive"),
            None,
            None,
            false,
        )
        .await
        .map(|_| ())
    }

    /// Read one operation, in either of the node's two shapes.
    pub async fn get_operation(&self, operation_id: &str) -> Result<OperationRecord, NodeError> {
        self.read_operation(operation_id, true).await
    }

    async fn read_operation(
        &self,
        operation_id: &str,
        idempotent: bool,
    ) -> Result<OperationRecord, NodeError> {
        let body = self
            .request(
                "GET",
                &format!("/v1/operations/{operation_id}"),
                None,
                Some(operation_id),
                idempotent,
            )
            .await?
            .unwrap_or(Value::Null);
        let record = OperationRecord::from_value(&body);
        // A member the node delivered late reaches `accepted` with a service id
        // the issuer was never told: hand it over so later reads sign it.
        if record.state() == OperationState::Accepted {
            if let Some(upstream) = record
                .state
                .get("upstream_operation_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                if let Some(signer) = self.signer() {
                    signer.learn_upstream_id(operation_id, upstream);
                }
            }
        }
        Ok(record)
    }

    /// Read one emission by the digest of its capacity evidence.
    ///
    /// The lookup that outlives the node: an operation id lives in one node's
    /// journal, while the issuer recomputes the digest from evidence it signed.
    /// The signed resource is the digest itself.
    pub async fn get_emission_by_commitment(
        &self,
        independence_ref: &str,
    ) -> Result<EmissionRecord, NodeError> {
        let body = self
            .request(
                "GET",
                &format!("/v1/emissions/by-commitment/{independence_ref}"),
                None,
                Some(independence_ref),
                true,
            )
            .await?
            .unwrap_or(Value::Null);
        serde_json::from_value(body.clone()).map_err(|e| NodeError {
            body: Some(body.to_string()),
            ..NodeError::new(format!(
                "emission lookup returned an unreadable record: {e}"
            ))
        })
    }

    /// List the emissions this integration has in flight since `since`
    /// (RFC 3339).
    ///
    /// `since` is signed and sent as the same string: the node relays it
    /// verbatim and the service verifies both halves over identical bytes.
    /// Check `truncated` before treating the list as complete.
    pub async fn list_unresolved_emissions(
        &self,
        since: &str,
        limit: Option<u32>,
    ) -> Result<UnresolvedEmissions, NodeError> {
        let mut query = format!("?since={}", utf8_percent_encode(since, QUERY_VALUE));
        if let Some(limit) = limit {
            query.push_str(&format!("&limit={limit}"));
        }
        let body = self
            .request(
                "GET",
                &format!("/v1/emissions/unresolved{query}"),
                None,
                Some(&format!("emissions:unresolved:{since}")),
                true,
            )
            .await?
            .unwrap_or(Value::Null);
        Ok(UnresolvedEmissions::from_value(&body))
    }

    /// Read this wait's own record and share what it says with its group.
    async fn read_and_share(
        &self,
        operation_id: &str,
        key: &str,
    ) -> Result<OperationRecord, NodeError> {
        let record = self.read_operation(operation_id, false).await?;
        let observed = (self.clock.now_ms(), observation_signature(&record));
        if let Some(group) = lock_groups(&self.poll_groups).get_mut(key) {
            group.latest = Some(observed);
        }
        Ok(record)
    }

    /// One check of a wait: its own record, read or, when another wait of this
    /// client on the same upstream operation has just seen it unchanged,
    /// reused.
    async fn poll_once(
        &self,
        operation_id: &str,
        last: Option<&OperationRecord>,
        waiter: &mut PollWaiter<'_>,
    ) -> Result<OperationRecord, NodeError> {
        let result = self.shared_read(operation_id, last, waiter).await;
        waiter.checked_at = self.clock.now_ms();
        result
    }

    async fn shared_read(
        &self,
        operation_id: &str,
        last: Option<&OperationRecord>,
        waiter: &mut PollWaiter<'_>,
    ) -> Result<OperationRecord, NodeError> {
        enum Step {
            Reuse,
            ReadAlone,
            Follow(tokio::sync::watch::Receiver<Option<bool>>),
            Lead(PollRound),
        }
        let key = last.and_then(upstream_key_of);
        waiter.join(key.clone());
        let (Some(key), Some(last)) = (key, last) else {
            return self.read_operation(operation_id, false).await;
        };
        let mine = observation_signature(last);
        let mut failed_rounds = 0;
        loop {
            let step = {
                let mut groups = lock_groups(&self.poll_groups);
                let now = self.clock.now_ms();
                match groups.get_mut(&key) {
                    None => Step::ReadAlone,
                    Some(group) => match &group.latest {
                        Some((at, seen))
                            if *at > waiter.checked_at
                                && now - at <= SHARED_OBSERVATION_MAX_AGE_MS =>
                        {
                            // Unchanged: reuse. Moved: this wait's own record
                            // says how, for it.
                            if *seen == mine {
                                Step::Reuse
                            } else {
                                Step::ReadAlone
                            }
                        }
                        _ => match &group.round {
                            Some(round)
                                if failed_rounds < SHARED_READ_FAILURES_BEFORE_READING_ALONE =>
                            {
                                Step::Follow(round.subscribe())
                            }
                            Some(_) => Step::ReadAlone,
                            None => {
                                let round = Arc::new(tokio::sync::watch::channel(None).0);
                                group.round = Some(round.clone());
                                Step::Lead(round)
                            }
                        },
                    },
                }
            };
            match step {
                Step::Reuse => return Ok(last.clone()),
                Step::ReadAlone => return self.read_and_share(operation_id, &key).await,
                Step::Follow(mut ended) => {
                    let ok = matches!(
                        ended.wait_for(Option::is_some).await.map(|v| *v),
                        Ok(Some(true))
                    );
                    if !ok {
                        failed_rounds += 1;
                    }
                }
                Step::Lead(round) => {
                    let mut lead = RoundLead {
                        groups: &self.poll_groups,
                        key: key.clone(),
                        round,
                        ok: false,
                    };
                    let result = self.read_and_share(operation_id, &key).await;
                    lead.ok = result.is_ok();
                    drop(lead);
                    return result;
                }
            }
        }
    }

    /// Poll until the operation reaches a terminal state.
    ///
    /// A wait that ends without one is an error ("did not reach a terminal
    /// state"): the operation is still progressing and its handle stays valid.
    /// A transient poll failure does not end the wait; five in a row do. A 404
    /// and `integration_not_active` end it at once. A pause the node asks for
    /// is waited out without counting it as a failure. See [`WaitOptions`] for
    /// the schedule.
    ///
    /// Concurrent waits of this client on emissions of the same submission set
    /// are coalesced: at each check one of them reads and the others reuse what
    /// it saw while the upstream state is unchanged, and each reads its own
    /// record once that state moves. Every wait keeps its own schedule, bounds
    /// and progress reports, and returns its own record. Dropping a wait
    /// cancels only that wait.
    pub async fn wait_for_operation(
        &self,
        operation_id: &str,
        options: &WaitOptions,
    ) -> Result<OperationRecord, NodeError> {
        let explicitly_fixed = options.interval_ms.is_some() || options.max_attempts.is_some();
        let mode = options.strategy.unwrap_or(if explicitly_fixed {
            WaitStrategy::Fixed
        } else {
            WaitStrategy::Auto
        });
        let interval = options.interval_ms.unwrap_or(1000);
        let base_ms = options.backoff_base_ms.unwrap_or(1000);
        let cap_ms = options.backoff_cap_ms.unwrap_or(30_000);
        let attempts_cap = options.max_attempts.unwrap_or(match mode {
            WaitStrategy::Fixed => 60,
            WaitStrategy::Auto => u32::MAX,
        });
        let wait_bound = options
            .max_wait_ms
            .map(|ms| ms as f64)
            .unwrap_or(match mode {
                WaitStrategy::Fixed => f64::INFINITY,
                WaitStrategy::Auto => DEFAULT_MAX_WAIT_MS as f64,
            });

        let started = self.clock.now_ms();
        let mut last: Option<OperationRecord> = None;
        let mut poll_errors = 0u32;
        let mut last_window: Option<SettlementWindowEstimate> = None;
        let mut last_settlement: Option<SettlementProgress> = None;
        let mut waiter = PollWaiter {
            groups: &self.poll_groups,
            key: None,
            checked_at: f64::NEG_INFINITY,
        };

        let mut attempt = 0u32;
        while attempt < attempts_cap {
            match self
                .poll_once(operation_id, last.as_ref(), &mut waiter)
                .await
            {
                Ok(record) => {
                    poll_errors = 0;
                    if record.settlement_window.is_some() {
                        last_window = record.settlement_window.clone();
                    }
                    if record.settlement_progress.is_some() {
                        last_settlement = record.settlement_progress.clone();
                    }
                    if record.state().is_terminal() {
                        return Ok(record);
                    }
                    last = Some(record);
                }
                Err(e) => {
                    if e.is_final_read_error() {
                        return Err(e);
                    }
                    if let Some(asked) = e.retry_after_ms() {
                        let asked = asked.clamp(RETRY_AFTER_MIN_MS, RETRY_AFTER_MAX_MS) as f64;
                        let left = wait_bound - (self.clock.now_ms() - started);
                        if left <= 0.0 {
                            break;
                        }
                        self.clock.sleep(asked.min(left) as u64).await;
                        attempt += 1;
                        continue;
                    }
                    poll_errors += 1;
                    if poll_errors >= 5 {
                        return Err(e);
                    }
                }
            }

            let now = self.clock.now_ms();
            let elapsed = now - started;
            let (delay_ms, past_estimate) = match mode {
                WaitStrategy::Fixed => (interval, false),
                WaitStrategy::Auto => next_poll_delay_ms(
                    attempt + 1,
                    now,
                    last_window.as_ref(),
                    last_settlement.as_ref(),
                    base_ms,
                    cap_ms,
                    self.clock.random(),
                ),
            };
            let remaining = wait_bound - elapsed;
            if remaining <= 0.0 {
                break;
            }
            let sleep_ms = (delay_ms as f64).min(remaining) as u64;

            let state = last
                .as_ref()
                .map_or("unknown".to_owned(), |r| r.state().to_string());
            let message = describe_wait(
                &state,
                elapsed,
                sleep_ms,
                past_estimate,
                last_window.as_ref(),
                last_settlement.as_ref(),
            );
            match &options.on_progress {
                Some(callback) => {
                    let progress = WaitProgress {
                        attempt: attempt + 1,
                        node_state: state,
                        next_check_in_ms: sleep_ms,
                        elapsed_ms: elapsed.max(0.0) as u64,
                        past_estimate,
                        window: last_window.clone(),
                        message,
                        settlement: last_settlement.clone(),
                    };
                    // A reporting callback never breaks the wait.
                    let _ = catch_unwind(AssertUnwindSafe(|| callback(&progress)));
                }
                None if sleep_ms >= QUIET_WAIT_WARN_MS || past_estimate => {
                    log::info!("[certcrypt] operation {operation_id}: {message}");
                }
                None => {}
            }

            self.clock.sleep(sleep_ms).await;
            attempt += 1;
        }

        let waited = self.clock.now_ms() - started;
        let mut message = format!(
            "operation {operation_id} did not reach a terminal state after {}s",
            round_half_up(waited / 1000.0)
        );
        if let Some(record) = &last {
            message.push_str(&format!(" (last state: {})", record.state()));
        }
        if let Some(window) = &last_window {
            if let Some(expected) = &window.expected_settled_by {
                message.push_str(&format!(
                    "; operator estimated window {} settled by {expected}",
                    window.window_profile
                ));
                if is_past_settlement_estimate(Some(window), self.clock.now_ms()) {
                    message.push_str(" — taking longer than that estimate");
                }
            } else if let Some(target) = &window.target_close_by {
                message.push_str(&format!(
                    "; node estimated window {} closed by {target}",
                    window.window_profile
                ));
                if is_past_settlement_estimate(Some(window), self.clock.now_ms()) {
                    message.push_str(" — taking longer than that estimate");
                }
            }
        }
        Err(NodeError::new(message))
    }

    /// Wait for the operation, then assemble the verification package an
    /// offline verifier consumes.
    ///
    /// The commitment inclusion proof is derived here, from
    /// `consumed_commitment_ids` in the independence proof, at the position of
    /// the commitment's own id: the digest of `capacity_evidence`. The node
    /// never returns it. See [`assemble_verification_package`] for when no
    /// package is built.
    pub async fn build_verification_package(
        &self,
        operation_id: &str,
        context: &VerificationContext,
        base_certificate: &Value,
        capacity_evidence: &CapacityEvidence,
        wait: &WaitOptions,
    ) -> Result<Value, NodeError> {
        let record = self.wait_for_operation(operation_id, wait).await?;
        if record.state() != OperationState::IndependentReady {
            return Err(NodeError::new(format!(
                "operation {operation_id} is not independent_ready (state: {}) — no proof to \
                 package",
                record.state()
            )));
        }
        let (Some(proof), Some(material)) = (
            record.independence_proof.as_deref(),
            record.settlement_material.as_deref(),
        ) else {
            return Err(NodeError::new(format!(
                "operation {operation_id} reached independent_ready but the node returned no \
                 proof/settlement material"
            )));
        };
        assemble_verification_package(
            proof,
            material,
            base_certificate,
            capacity_evidence,
            context,
        )
        .map_err(|e| NodeError::new(format!("{e} (operation {operation_id})")))
    }
}

/// Assemble a verification package from artifacts already in hand: the base64
/// independence proof and settlement material, and what the issuer kept.
///
/// Nothing in it is node-supplied: the inclusion proof is derived from the
/// proof's own `consumed_commitment_ids`, at the position of the commitment's
/// own id. That id is the digest of `capacity_evidence` (capacity.evidence/1
/// defines the commitment id as that digest). The list is in the canonical
/// order of the submission set, which is not the order of the submit call, and
/// names only the accepted members, so the position a member had in the call
/// says nothing about its place there.
///
/// # Errors
///
/// No package is built when either artifact is not base64 JSON, or when
/// `consumed_commitment_ids` is absent or empty, holds anything but strings, or
/// does not name this commitment exactly once: guessing a position would build
/// a proof that fails verification.
pub fn assemble_verification_package(
    independence_proof_b64: &str,
    settlement_material_b64: &str,
    base_certificate: &Value,
    capacity_evidence: &CapacityEvidence,
    context: &VerificationContext,
) -> Result<Value, NodeError> {
    let decode = |b64: &str, what: &str| -> Result<Value, NodeError> {
        let bytes = B64
            .decode(b64)
            .map_err(|_| NodeError::new(format!("{what} is not base64")))?;
        serde_json::from_slice(&bytes).map_err(|_| NodeError::new(format!("{what} is not JSON")))
    };
    let independence_proof = decode(independence_proof_b64, "independence_proof")?;
    let settlement_material = decode(settlement_material_b64, "settlement_material")?;
    let entries = independence_proof
        .get("consumed_commitment_ids")
        .and_then(Value::as_array)
        .filter(|ids| !ids.is_empty())
        .ok_or_else(|| {
            NodeError::new(
                "independence_proof has no consumed_commitment_ids — cannot derive the inclusion \
                 proof",
            )
        })?;
    let consumed: Vec<String> = entries
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or_else(|| {
            NodeError::new(
                "independence_proof lists a consumed commitment id that is not a string — cannot \
                 derive the inclusion proof",
            )
        })?;
    let commitment_id = evidence_digest_hex(capacity_evidence);
    let mut positions = consumed
        .iter()
        .enumerate()
        .filter(|(_, id)| **id == commitment_id)
        .map(|(i, _)| i);
    let index = match (positions.next(), positions.next()) {
        (Some(index), None) => index,
        (None, _) => {
            return Err(NodeError::new(format!(
                "the independence_proof does not list this commitment ({commitment_id}) — no \
                 package is built"
            )))
        }
        (Some(_), Some(_)) => {
            return Err(NodeError::new(format!(
                "the independence_proof lists this commitment ({commitment_id}) more than once — \
                 no package is built"
            )))
        }
    };
    let inclusion = build_commitment_inclusion_proof(&consumed, index)
        .map_err(|e| NodeError::new(e.to_string()))?;

    let mut package = serde_json::Map::new();
    package.insert("base_certificate".into(), base_certificate.clone());
    package.insert("independence_proof".into(), independence_proof);
    package.insert("verification_context".into(), json!(context));
    package.insert("commitment_inclusion_proof".into(), json!(inclusion));
    package.insert("settlement_material".into(), settlement_material);
    package.insert("capacity_evidence".into(), json!(capacity_evidence));
    Ok(Value::Object(package))
}
