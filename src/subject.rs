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

//! `canonical_bytes(subject)` by subject profile, issuer side.
//!
//! The issuer derives the SAME `subject_local_digest_hex = SHA3-256(canonical_bytes)`
//! the verifier recomputes from the original material; a one-byte divergence
//! breaks the subject commitment. Pinned by the conformance families
//! `subject-*`. An unsupported profile fails closed: there is no fallback to
//! another profile.
//!
//! `subject.text/1` and `subject.email/1` work on the RAW bytes and never go
//! through a platform string, which could normalize line endings, strip a BOM or
//! replace invalid UTF-8, each of which changes the committed digest.

use capacity_artifacts::canonical::canonicalize;
use serde_json::Value;

use crate::strict_json::{strict_json_parse_bytes, StrictJsonError};
use crate::subject_preconditions::{
    assert_ai_decision_precondition, assert_collection_precondition,
    assert_context_snapshot_precondition, SubjectPreconditionError,
};

/// `subject.binary/1`: the exact input bytes.
pub const SUBJECT_BINARY: &str = "subject.binary/1";
/// `subject.text/1`: CRLF line endings and exactly one trailing CRLF.
pub const SUBJECT_TEXT: &str = "subject.text/1";
/// `subject.email/1`: RFC 5322 message, headers unfolded.
pub const SUBJECT_EMAIL: &str = "subject.email/1";
/// `subject.collection/1`: a declared collection of committed leaves.
pub const SUBJECT_COLLECTION: &str = "subject.collection/1";
/// `subject.ai-decision/1`: a closed, multimodal AI decision record.
pub const SUBJECT_AI_DECISION: &str = "subject.ai-decision/1";
/// `subject.context-snapshot/1`: a number-free JSON snapshot.
pub const SUBJECT_CONTEXT_SNAPSHOT: &str = "subject.context-snapshot/1";

/// Profiles this SDK canonicalizes.
pub const SUPPORTED_SUBJECT_PROFILES: [&str; 6] = [
    SUBJECT_BINARY,
    SUBJECT_TEXT,
    SUBJECT_EMAIL,
    SUBJECT_COLLECTION,
    SUBJECT_AI_DECISION,
    SUBJECT_CONTEXT_SNAPSHOT,
];

const AI_DECISION_MAX_RECORD_BYTES: usize = 1024 * 1024;
const CR: u8 = 0x0d;
const LF: u8 = 0x0a;

/// Why a subject has no canonical bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SubjectError {
    /// The declared profile is not one this SDK supports.
    #[error("unsupported subject profile: {0}")]
    UnsupportedProfile(String),
    /// The material is not strict JSON.
    #[error(transparent)]
    Json(#[from] StrictJsonError),
    /// The material violates its profile.
    #[error(transparent)]
    Precondition(#[from] SubjectPreconditionError),
    /// The value could not be canonicalized.
    #[error("canonicalization failed: {0}")]
    Canonicalization(String),
}

fn is_wsp(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// CR, LF and CRLF to CRLF in one left-to-right pass; CRLF is matched first, so
/// one CRLF never becomes two.
fn normalize_line_endings(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 2);
    let mut i = 0;
    while i < data.len() {
        if data[i] == CR && data.get(i + 1) == Some(&LF) {
            out.extend_from_slice(b"\r\n");
            i += 2;
        } else if data[i] == CR || data[i] == LF {
            out.extend_from_slice(b"\r\n");
            i += 1;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

/// The maximal trailing CRLF run collapses to exactly one CRLF.
fn collapse_trailing_crlf(data: &[u8]) -> Vec<u8> {
    let mut end = data.len();
    while end >= 2 && data[end - 2] == CR && data[end - 1] == LF {
        end -= 2;
    }
    let mut out = data[..end].to_vec();
    out.extend_from_slice(b"\r\n");
    out
}

fn canonicalize_text(material: &[u8]) -> Vec<u8> {
    collapse_trailing_crlf(&normalize_line_endings(material))
}

fn canonicalize_email(material: &[u8]) -> Vec<u8> {
    let m = normalize_line_endings(material);
    // Split at the FIRST CRLF CRLF.
    let split = m.windows(4).position(|w| w == b"\r\n\r\n");
    let (headers, body): (&[u8], &[u8]) = match split {
        Some(i) => (&m[..i], &m[i + 4..]),
        None => (&m[..], &[]),
    };
    // Unfold headers only (RFC 5322 §2.2.3): delete each CRLF immediately
    // followed by WSP; the WSP itself is kept byte for byte.
    let mut out = Vec::with_capacity(m.len() + 4);
    let mut i = 0;
    while i < headers.len() {
        if headers[i] == CR
            && i + 2 < headers.len()
            && headers[i + 1] == LF
            && is_wsp(headers[i + 2])
        {
            i += 2;
        } else {
            out.push(headers[i]);
            i += 1;
        }
    }
    out.extend_from_slice(b"\r\n\r\n");
    // A non-empty body ends in exactly one CRLF; an empty body stays empty.
    if !body.is_empty() {
        out.extend_from_slice(&collapse_trailing_crlf(body));
    }
    out
}

/// JSON-object subjects: strict parse, profile precondition, then RFC 8785 of
/// the VALUE, so member order and whitespace in the source do not reach the
/// digest.
fn canonicalize_json_subject(profile: &str, material: &[u8]) -> Result<Vec<u8>, SubjectError> {
    const P: &str = SUBJECT_AI_DECISION;
    let ai = profile == SUBJECT_AI_DECISION;
    if ai && material.len() > AI_DECISION_MAX_RECORD_BYTES {
        return Err(SubjectPreconditionError {
            profile: P,
            detail: "record source exceeds 1 MiB".into(),
        }
        .into());
    }
    if ai && material.starts_with(b"\xef\xbb\xbf") {
        return Err(SubjectPreconditionError {
            profile: P,
            detail: "record source must not begin with a UTF-8 BOM".into(),
        }
        .into());
    }
    let value: Value = strict_json_parse_bytes(material)?;
    match profile {
        SUBJECT_COLLECTION => assert_collection_precondition(&value)?,
        SUBJECT_AI_DECISION => assert_ai_decision_precondition(&value)?,
        _ => assert_context_snapshot_precondition(&value)?,
    }
    let canonical =
        canonicalize(&value).map_err(|e| SubjectError::Canonicalization(e.to_string()))?;
    if ai && canonical.len() > AI_DECISION_MAX_RECORD_BYTES {
        return Err(SubjectPreconditionError {
            profile: P,
            detail: "canonical record exceeds 1 MiB".into(),
        }
        .into());
    }
    Ok(canonical)
}

/// `canonical_bytes(subject)` under the declared profile.
pub fn canonical_bytes_for_subject(
    profile: &str,
    material: &[u8],
) -> Result<Vec<u8>, SubjectError> {
    match profile {
        SUBJECT_BINARY => Ok(material.to_vec()),
        SUBJECT_TEXT => Ok(canonicalize_text(material)),
        SUBJECT_EMAIL => Ok(canonicalize_email(material)),
        SUBJECT_COLLECTION | SUBJECT_AI_DECISION | SUBJECT_CONTEXT_SNAPSHOT => {
            canonicalize_json_subject(profile, material)
        }
        other => Err(SubjectError::UnsupportedProfile(other.to_owned())),
    }
}

/// `commitment_digest_hex = SHA3-256(ASCII(nonce_hex) || ASCII(subject_local_digest_hex))`
/// (CCCP/1 §8.1): the concatenation is of the two hex STRINGS, not of the
/// binary digests.
pub fn compute_subject_commitment(nonce_hex: &str, subject_local_digest_hex: &str) -> String {
    let mut preimage = Vec::with_capacity(nonce_hex.len() + subject_local_digest_hex.len());
    preimage.extend_from_slice(nonce_hex.as_bytes());
    preimage.extend_from_slice(subject_local_digest_hex.as_bytes());
    crate::digest::digest_hex_bytes(&preimage)
}

/// `subject_local_digest_hex = SHA3-256(canonical_bytes(subject))`.
pub fn subject_local_digest_hex(profile: &str, material: &[u8]) -> Result<String, SubjectError> {
    Ok(crate::digest::digest_hex_bytes(
        &canonical_bytes_for_subject(profile, material)?,
    ))
}
