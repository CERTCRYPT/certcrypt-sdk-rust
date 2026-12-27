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

//! The transport-retry policy: after a failed request to the node, wait as long
//! as the node asked, back off, or give up.
//!
//! Every client of a node applies these rules identically, so that a node's
//! temporary refusal (503 or 429 with `Retry-After`) never becomes one
//! client's lost submission:
//!
//! - `Retry-After` is read as a whole number of seconds only.
//! - A `Retry-After` sent with 503 or 429 is honored exactly, clamped to
//!   1 s – 15 min, and is not a failed attempt.
//! - Everything else retryable is a counted attempt with full-jitter backoff.
//! - An attempt limit applies only when the caller sets one.
//! - Retrying ends on a time budget (120 s by default), not on a count of quick
//!   failures: a node that restarts in 20 s is waited out however many times the
//!   connection was refused meanwhile.
//! - A 4xx other than 408, 425 and 429 is about the request, not the transport,
//!   and is handed back rather than retried.

/// The policy a client runs under. `None` means no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total time budget from the first attempt, in milliseconds.
    pub max_elapsed_ms: Option<u64>,
    /// Maximum counted attempts, the first included. 1 disables retrying.
    pub max_attempts: Option<u32>,
    /// Attempt `n` waits a draw under `base · 2^(n-1)` milliseconds.
    pub backoff_base_ms: u64,
    /// Cap on one backoff wait, in milliseconds.
    pub backoff_cap_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RETRY_DEFAULTS
    }
}

/// What a client does when the caller configures nothing.
pub const RETRY_DEFAULTS: RetryPolicy = RetryPolicy {
    max_elapsed_ms: Some(120_000),
    max_attempts: None,
    backoff_base_ms: 200,
    backoff_cap_ms: 30_000,
};

/// Lower bound on an honored `Retry-After`, in milliseconds.
pub const RETRY_AFTER_MIN_MS: u64 = 1_000;
/// Upper bound on an honored `Retry-After`, in milliseconds.
pub const RETRY_AFTER_MAX_MS: u64 = 900_000;

/// One failed request, as the policy sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportOutcome {
    /// No HTTP answer at all: refused, reset, timed out.
    Transport,
    /// An HTTP answer with this status and the raw `Retry-After`, if any.
    Http {
        /// The status.
        status: u16,
        /// The raw `Retry-After` header.
        retry_after: Option<String>,
    },
}

/// What to do after one failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    /// Hand the failure back: it is about the request.
    Return,
    /// Stop retrying: the budget is spent.
    GiveUp,
    /// Wait exactly this long, as the node asked. Not a counted attempt.
    WaitAsAsked {
        /// The wait, in milliseconds.
        wait_ms: u64,
    },
    /// Back off for a random wait up to this ceiling. A counted attempt.
    Backoff {
        /// The ceiling the wait is drawn under, in milliseconds.
        wait_ms_max: u64,
    },
}

/// The ECMAScript white space and line terminators, which is what the policy
/// trims around a `Retry-After`.
fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

/// Read a `Retry-After` as a whole number of seconds, trimmed, in milliseconds.
///
/// Anything else (an HTTP date, a sign, a fraction, text) counts as absent. A
/// number too large to represent means "as long as anyone could mean", and the
/// clamp brings it to the ceiling.
pub fn parse_retry_after(raw: Option<&str>) -> Option<u64> {
    let t = raw?.trim_matches(is_js_whitespace);
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(
        t.parse::<u64>()
            .ok()
            .and_then(|s| s.checked_mul(1000))
            .unwrap_or(u64::MAX),
    )
}

fn is_transient(status: u16) -> bool {
    matches!(status, 408 | 425 | 429) || (500..=599).contains(&status)
}

/// The decision after one failure. `counted_before` is the number of counted
/// attempts before it; `elapsed_ms` the time since the first attempt.
pub fn decide_retry(
    policy: &RetryPolicy,
    outcome: &TransportOutcome,
    counted_before: u32,
    elapsed_ms: u64,
) -> RetryDecision {
    if let TransportOutcome::Http { status, .. } = outcome {
        if !is_transient(*status) {
            return RetryDecision::Return;
        }
    }
    if policy.max_elapsed_ms.is_some_and(|max| elapsed_ms >= max) {
        return RetryDecision::GiveUp;
    }
    if let TransportOutcome::Http {
        status: 503 | 429,
        retry_after,
    } = outcome
    {
        if let Some(asked) = parse_retry_after(retry_after.as_deref()) {
            let wait_ms = asked.clamp(RETRY_AFTER_MIN_MS, RETRY_AFTER_MAX_MS);
            if policy
                .max_elapsed_ms
                .is_some_and(|max| elapsed_ms.saturating_add(wait_ms) > max)
            {
                // A shorter wait cannot succeed.
                return RetryDecision::GiveUp;
            }
            return RetryDecision::WaitAsAsked { wait_ms };
        }
    }
    let n = counted_before.saturating_add(1);
    if policy.max_attempts.is_some_and(|max| n >= max) {
        return RetryDecision::GiveUp;
    }
    let exponential = 1u64
        .checked_shl(n - 1)
        .map_or(u64::MAX, |f| policy.backoff_base_ms.saturating_mul(f));
    let mut wait_ms_max = policy.backoff_cap_ms.min(exponential);
    if let Some(max) = policy.max_elapsed_ms {
        // Never exceed the configured time budget.
        wait_ms_max = wait_ms_max.min(max - elapsed_ms);
    }
    RetryDecision::Backoff { wait_ms_max }
}

/// A full-jitter draw under a backoff ceiling, from `random` in `[0, 1)`.
///
/// Uniform over the whole window: under a thundering herd a halved window
/// leaves every client's retries clustered in its back half, colliding again.
pub fn draw_backoff_ms(wait_ms_max: u64, random: f64) -> u64 {
    (random.clamp(0.0, 1.0) * (wait_ms_max as f64 + 1.0)) as u64
}
