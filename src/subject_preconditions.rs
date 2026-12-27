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

//! Preconditions of the JSON-object subject profiles, enforced BEFORE
//! canonicalization.
//!
//! Each profile defines `canonical_bytes(subject)` only for an object that
//! satisfies it in full; for any other object the profile does not apply and the
//! implementation fails closed. Conformance is a precondition of
//! canonicalization, not a separate later check.

use std::collections::HashSet;
use std::sync::LazyLock;

use chrono::NaiveDateTime;
use regex_lite::Regex;
use serde_json::{Map, Value};

/// A JSON-object subject violates its profile.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("subject precondition failed for {profile}: {detail}")]
pub struct SubjectPreconditionError {
    /// The profile whose precondition failed.
    pub profile: &'static str,
    /// What failed.
    pub detail: String,
}

fn err(profile: &'static str, detail: impl Into<String>) -> SubjectPreconditionError {
    SubjectPreconditionError {
        profile,
        detail: detail.into(),
    }
}

static HEX64: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").unwrap());
static CANONICAL_UINT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[1-9][0-9]*$").unwrap());
static DECISION_TIME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])\.([0-9]{3})Z$",
    )
    .unwrap()
});
static AI_PART_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9._-]{0,63}$").unwrap());
static MEDIA_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$").unwrap()
});

/// `subject.ai-decision/1` §7.4: the profiles an input or output may be declared under.
pub const AI_DECISION_IO_PROFILES: [&str; 4] = [
    "subject.text/1",
    "subject.binary/1",
    "subject.email/1",
    "subject.ai-decision/1",
];

const AI_MAX_PARTS: usize = 256;
const AI_MAX_MAP_MEMBERS: usize = 128;

fn at(path: &str) -> &str {
    if path.is_empty() {
        "(root)"
    } else {
        path
    }
}

fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    }
}

/// Every value at any depth is a JSON string, object or array: no number,
/// boolean or null. This keeps RFC 8785 free of number serialization.
fn assert_string_only(
    profile: &'static str,
    value: &Value,
    path: &str,
) -> Result<(), SubjectPreconditionError> {
    match value {
        Value::String(_) => Ok(()),
        Value::Array(items) => {
            for (i, el) in items.iter().enumerate() {
                assert_string_only(profile, el, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                assert_string_only(profile, v, &join(path, k))?;
            }
            Ok(())
        }
        other => {
            let kind = match other {
                Value::Null => "null",
                Value::Bool(_) => "boolean",
                _ => "number",
            };
            Err(err(
                profile,
                format!(
                    "value at {} is a JSON {kind}; every value must be a string, object, or array (no numbers/booleans/nulls)",
                    at(path)
                ),
            ))
        }
    }
}

fn as_str<'a>(
    profile: &'static str,
    obj: &'a Map<String, Value>,
    key: &str,
    label: &str,
) -> Result<&'a str, SubjectPreconditionError> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| err(profile, format!("{label} must be a string")))
}

/// `subject.collection/1`: exactly four members, plus leaf and cardinality shape.
pub fn assert_collection_precondition(value: &Value) -> Result<(), SubjectPreconditionError> {
    const P: &str = "subject.collection/1";
    let obj = value
        .as_object()
        .ok_or_else(|| err(P, "subject is not a JSON object"))?;
    const REQUIRED: [&str; 4] = [
        "commitment_scheme",
        "root",
        "declared_cardinality",
        "leaves",
    ];
    const STRINGS: [&str; 3] = ["commitment_scheme", "root", "declared_cardinality"];
    for k in REQUIRED {
        if !obj.contains_key(k) {
            return Err(err(P, format!("missing member \"{k}\"")));
        }
    }
    for (k, v) in obj {
        if !REQUIRED.contains(&k.as_str()) {
            return Err(err(
                P,
                format!("unexpected member \"{k}\" (exactly four members allowed)"),
            ));
        }
        if STRINGS.contains(&k.as_str()) && !v.is_string() {
            return Err(err(P, format!("member \"{k}\" must be a string")));
        }
    }

    // The leaves' order is load-bearing: a leaf's position IS its index.
    let leaves = match obj.get("leaves") {
        Some(Value::Array(l)) if !l.is_empty() => l,
        _ => return Err(err(P, "\"leaves\" must be a non-empty array")),
    };
    for (i, leaf) in leaves.iter().enumerate() {
        let leaf = leaf
            .as_object()
            .ok_or_else(|| err(P, format!("\"leaves[{i}]\" must be an object")))?;
        if leaf.len() != 2
            || !leaf.contains_key("profile")
            || !leaf.contains_key("commitment_digest_hex")
        {
            return Err(err(
                P,
                format!("\"leaves[{i}]\" must contain exactly \"profile\" and \"commitment_digest_hex\""),
            ));
        }
        for (k, v) in leaf {
            if !v.is_string() {
                return Err(err(P, format!("\"leaves[{i}].{k}\" must be a string")));
            }
        }
        let digest = as_str(P, leaf, "commitment_digest_hex", "commitment_digest_hex")?;
        if !HEX64.is_match(digest) {
            return Err(err(
                P,
                format!(
                    "\"leaves[{i}].commitment_digest_hex\" must be 64 lowercase hex characters"
                ),
            ));
        }
    }

    // Canonical unsigned base-10, no sign, no leading zeros, > 0, ≤ 2^64 − 1, and
    // equal to the number of leaves: billing reads it, so it must agree with the
    // array rather than be derived from it.
    let dc = as_str(P, obj, "declared_cardinality", "\"declared_cardinality\"")?;
    if !CANONICAL_UINT.is_match(dc) {
        return Err(err(
            P,
            "\"declared_cardinality\" must be a canonical unsigned base-10 integer with no sign and no leading zeros",
        ));
    }
    if dc.parse::<u64>().is_err() {
        return Err(err(P, "\"declared_cardinality\" exceeds 2^64 − 1"));
    }
    if leaves.len().to_string() != dc {
        return Err(err(
            P,
            format!(
                "\"declared_cardinality\" ({dc}) does not equal the number of leaves ({})",
                leaves.len()
            ),
        ));
    }

    if as_str(P, obj, "commitment_scheme", "\"commitment_scheme\"")?
        == "collection.merkle-sha3-256/1"
        && !HEX64.is_match(as_str(P, obj, "root", "\"root\"")?)
    {
        return Err(err(
            P,
            "\"root\" must be a 64-character lowercase hex string under collection.merkle-sha3-256/1",
        ));
    }

    assert_string_only(P, value, "")
}

fn decision_time(
    profile: &'static str,
    value: &Value,
    member: &str,
) -> Result<NaiveDateTime, SubjectPreconditionError> {
    let s = value
        .as_str()
        .filter(|s| DECISION_TIME.is_match(s))
        .ok_or_else(|| {
            err(
                profile,
                format!("\"{member}\" must be UTC with milliseconds (YYYY-MM-DDTHH:MM:SS.sssZ)"),
            )
        })?;
    NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.3fZ").map_err(|_| {
        err(
            profile,
            format!("\"{member}\" is not a real Gregorian date"),
        )
    })
}

fn assert_flat_string_map(
    profile: &'static str,
    value: &Value,
    name: &str,
) -> Result<(), SubjectPreconditionError> {
    let obj = value.as_object().ok_or_else(|| {
        err(
            profile,
            format!("\"{name}\" must be an object when present"),
        )
    })?;
    if obj.len() > AI_MAX_MAP_MEMBERS {
        return Err(err(
            profile,
            format!("\"{name}\" may contain at most {AI_MAX_MAP_MEMBERS} members"),
        ));
    }
    for (k, v) in obj {
        if !v.is_string() {
            return Err(err(profile, format!("\"{name}.{k}\" must be a string")));
        }
    }
    Ok(())
}

fn assert_nested_string_object<'a>(
    profile: &'static str,
    value: &'a Value,
    name: &str,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a Map<String, Value>, SubjectPreconditionError> {
    let obj = value
        .as_object()
        .ok_or_else(|| err(profile, format!("member \"{name}\" must be an object")))?;
    for k in required {
        if !obj.contains_key(*k) {
            return Err(err(profile, format!("\"{name}\" missing member \"{k}\"")));
        }
    }
    for (k, v) in obj {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            return Err(err(
                profile,
                format!("\"{name}\" has unexpected member \"{k}\""),
            ));
        }
        if !v.is_string() {
            return Err(err(profile, format!("\"{name}.{k}\" must be a string")));
        }
    }
    Ok(obj)
}

/// `subject.ai-decision/1`: the closed, multimodal decision record.
pub fn assert_ai_decision_precondition(value: &Value) -> Result<(), SubjectPreconditionError> {
    const P: &str = "subject.ai-decision/1";
    let obj = value
        .as_object()
        .ok_or_else(|| err(P, "record is not a JSON object"))?;

    // String-only first: it keeps JCS number-free and rules out booleans and
    // nulls for every member checked below.
    assert_string_only(P, value, "")?;

    const REQUIRED: [&str; 8] = [
        "profile",
        "decision_id",
        "decided_at",
        "model",
        "observation_scope",
        "input",
        "output",
        "decision",
    ];
    const OPTIONAL: [&str; 5] = [
        "parameters",
        "context",
        "started_at",
        "actor_id",
        "policy_ref",
    ];
    for k in REQUIRED {
        if !obj.contains_key(k) {
            return Err(err(P, format!("missing required member \"{k}\"")));
        }
    }
    for k in obj.keys() {
        if !REQUIRED.contains(&k.as_str()) && !OPTIONAL.contains(&k.as_str()) {
            return Err(err(P, format!("unexpected member \"{k}\"")));
        }
    }
    for k in ["profile", "decision_id", "decision", "observation_scope"] {
        if !obj[k].is_string() {
            return Err(err(P, format!("member \"{k}\" must be a string")));
        }
    }
    if obj["profile"] != P {
        return Err(err(P, format!("\"profile\" must equal \"{P}\"")));
    }
    if !AI_PART_ID.is_match(obj["decision_id"].as_str().unwrap_or_default()) {
        return Err(err(P, "\"decision_id\" is not a canonical identifier"));
    }
    if obj["decision"].as_str().unwrap_or_default().is_empty() {
        return Err(err(P, "\"decision\" must not be empty"));
    }
    if !matches!(
        obj["observation_scope"].as_str(),
        Some("client" | "runtime")
    ) {
        return Err(err(
            P,
            "\"observation_scope\" must be \"client\" or \"runtime\"",
        ));
    }
    let decided_at = decision_time(P, &obj["decided_at"], "decided_at")?;
    if let Some(started) = obj.get("started_at") {
        if decision_time(P, started, "started_at")? > decided_at {
            return Err(err(P, "\"started_at\" must not be after \"decided_at\""));
        }
    }

    let model =
        assert_nested_string_object(P, &obj["model"], "model", &["id", "provider"], &["version"])?;
    for member in ["id", "provider", "version"] {
        if let Some(v) = model.get(member) {
            if v.as_str().unwrap_or_default().is_empty() {
                return Err(err(P, format!("\"model.{member}\" must not be empty")));
            }
        }
    }

    let mut seen_ids = HashSet::new();
    let mut seen_nonces = HashSet::new();
    let mut part_count = 0usize;
    for side in ["input", "output"] {
        let parts = match &obj[side] {
            Value::Array(p) if !p.is_empty() => p,
            _ => return Err(err(P, format!("\"{side}\" must be a non-empty array"))),
        };
        part_count += parts.len();
        for (index, part) in parts.iter().enumerate() {
            let name = format!("{side}[{index}]");
            let part = assert_nested_string_object(
                P,
                part,
                &name,
                &[
                    "id",
                    "role",
                    "media_type",
                    "profile",
                    "material_nonce_hex",
                    "commitment_digest_hex",
                ],
                &[],
            )?;
            let s = |k: &str| part[k].as_str().unwrap_or_default();
            if !AI_PART_ID.is_match(s("id")) {
                return Err(err(
                    P,
                    format!("\"{name}.id\" is not a canonical part identifier"),
                ));
            }
            if !seen_ids.insert(s("id").to_owned()) {
                return Err(err(P, format!("material id {:?} is duplicated", s("id"))));
            }
            if s("role").is_empty() {
                return Err(err(P, format!("\"{name}.role\" must not be empty")));
            }
            if !MEDIA_TYPE.is_match(s("media_type")) {
                return Err(err(
                    P,
                    format!(
                        "\"{name}.media_type\" must be a lowercase MIME essence without parameters"
                    ),
                ));
            }
            if !AI_DECISION_IO_PROFILES.contains(&s("profile")) {
                return Err(err(
                    P,
                    format!("\"{name}.profile\" is not an admitted material profile"),
                ));
            }
            if !HEX64.is_match(s("material_nonce_hex")) {
                return Err(err(
                    P,
                    format!("\"{name}.material_nonce_hex\" must be 64 lowercase hex characters"),
                ));
            }
            if !seen_nonces.insert(s("material_nonce_hex").to_owned()) {
                return Err(err(
                    P,
                    format!("material nonce {:?} is duplicated", s("material_nonce_hex")),
                ));
            }
            if !HEX64.is_match(s("commitment_digest_hex")) {
                return Err(err(
                    P,
                    format!("\"{name}.commitment_digest_hex\" must be 64 lowercase hex characters"),
                ));
            }
        }
    }
    if part_count > AI_MAX_PARTS {
        return Err(err(
            P,
            format!("input and output together may contain at most {AI_MAX_PARTS} parts"),
        ));
    }
    for map_name in ["parameters", "context"] {
        if let Some(v) = obj.get(map_name) {
            assert_flat_string_map(P, v, map_name)?;
        }
    }
    Ok(())
}

/// `subject.context-snapshot/1` §7.1: no JSON number at any depth.
///
/// Booleans and nulls are allowed, unlike the string-only profiles: this profile
/// fixes no member set (the snapshot shape belongs to CCVP/1), and §7 requires
/// keeping the input's boolean and null semantics. Only numbers are excluded,
/// because number serialization is the one RFC 8785 divergence across languages.
pub fn assert_context_snapshot_precondition(value: &Value) -> Result<(), SubjectPreconditionError> {
    const P: &str = "subject.context-snapshot/1";
    if !value.is_object() {
        return Err(err(P, "snapshot is not a JSON object"));
    }
    assert_no_json_number(P, value, "")
}

fn assert_no_json_number(
    profile: &'static str,
    value: &Value,
    path: &str,
) -> Result<(), SubjectPreconditionError> {
    match value {
        Value::Number(_) => Err(err(
            profile,
            format!(
                "value at {} is a JSON number; every numeric-looking value must be carried as a JSON string so RFC 8785 canonicalization converges across languages",
                at(path)
            ),
        )),
        Value::Array(items) => {
            for (i, el) in items.iter().enumerate() {
                assert_no_json_number(profile, el, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                assert_no_json_number(profile, v, &join(path, k))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
