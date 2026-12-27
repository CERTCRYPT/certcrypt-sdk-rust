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

//! RFC 3339 second-precision UTC timestamps, the form the canonical bytes carry.
//!
//! A sub-second instant is **rejected rather than truncated**: dropping the
//! fraction would change the instant the caller meant to record, and the
//! certificate would attest to a time nobody chose.

use chrono::{DateTime, NaiveDateTime, Timelike, Utc};

/// The timestamp is not second-precision UTC.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("timestamp: {0}")]
pub struct TimestampError(pub String);

const FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";

/// Normalize an instant to `YYYY-MM-DDTHH:MM:SSZ`. Fails on a sub-second instant.
pub fn to_rfc3339_seconds(t: &DateTime<Utc>) -> Result<String, TimestampError> {
    if t.nanosecond() != 0 {
        return Err(TimestampError(
            "must fall on a whole second (no sub-second precision is allowed in the canonical bytes)"
                .into(),
        ));
    }
    Ok(t.format(FORMAT).to_string())
}

fn has_shape(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

/// A caller-supplied string is accepted only if it already is
/// `YYYY-MM-DDTHH:MM:SSZ`, and is returned unchanged. Anything else fails rather
/// than being reformatted, since reformatting would hide an offset the caller
/// believed was applied.
pub fn to_rfc3339_seconds_str(s: &str) -> Result<String, TimestampError> {
    if has_shape(s)
        && !s.starts_with("0000")
        && &s[17..19] < "60"
        && NaiveDateTime::parse_from_str(s, FORMAT).is_ok()
    {
        Ok(s.to_owned())
    } else {
        Err(TimestampError(format!(
            "timestamp string must be RFC 3339 UTC second precision (…Z, no fractional seconds), got {s:?}"
        )))
    }
}

/// Parse `YYYY-MM-DDTHH:MM:SSZ` into an instant; it must name a real date.
pub fn parse_rfc3339_seconds(s: &str) -> Result<DateTime<Utc>, TimestampError> {
    to_rfc3339_seconds_str(s)?;
    NaiveDateTime::parse_from_str(s, FORMAT)
        .map(|n| n.and_utc())
        .map_err(|_| TimestampError(format!("{s:?} is not a real instant")))
}

/// `issued_at + seconds`, keeping second precision.
pub fn add_seconds(issued_at: &str, seconds: i64) -> Result<String, TimestampError> {
    let t = parse_rfc3339_seconds(issued_at)? + chrono::Duration::seconds(seconds);
    to_rfc3339_seconds(&t)
}

/// An instant as the caller has it: a `DateTime<Utc>`, or a string already in
/// `YYYY-MM-DDTHH:MM:SSZ` form. Either becomes the canonical string with
/// [`Timestamp::to_rfc3339_seconds`], under the rules above.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Timestamp {
    /// An instant; it must fall on a whole second.
    Instant(DateTime<Utc>),
    /// A string; it must already be second-precision UTC.
    Text(String),
}

impl Timestamp {
    /// The canonical `YYYY-MM-DDTHH:MM:SSZ` form.
    pub fn to_rfc3339_seconds(&self) -> Result<String, TimestampError> {
        match self {
            Timestamp::Instant(t) => to_rfc3339_seconds(t),
            Timestamp::Text(s) => to_rfc3339_seconds_str(s),
        }
    }
}

impl From<DateTime<Utc>> for Timestamp {
    fn from(t: DateTime<Utc>) -> Self {
        Timestamp::Instant(t)
    }
}

impl From<&str> for Timestamp {
    fn from(s: &str) -> Self {
        Timestamp::Text(s.to_owned())
    }
}

impl From<String> for Timestamp {
    fn from(s: String) -> Self {
        Timestamp::Text(s)
    }
}
