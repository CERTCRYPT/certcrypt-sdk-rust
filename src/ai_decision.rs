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

//! Builders for salted `subject.ai-decision/1` subjects.
//!
//! Each input and output part is committed under its own profile with its own
//! fresh nonce, so a part can be opened later without revealing the others. The
//! record carries only the commitments; the original material stays with the
//! issuer.

use std::collections::{BTreeMap, HashSet};

use serde_json::{json, Map, Value};

use crate::base_certificate::{generate_nonce_hex, SubjectInput};
use crate::random::RandomnessError;
use crate::subject::{
    canonical_bytes_for_subject, compute_subject_commitment, subject_local_digest_hex,
    SubjectError, SUBJECT_AI_DECISION,
};

/// One input or output part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiDecisionMaterialInput {
    /// The part id, unique in the record.
    pub id: String,
    /// Its role, e.g. `prompt` or `answer`.
    pub role: String,
    /// A lowercase MIME essence, e.g. `text/plain`.
    pub media_type: String,
    /// The subject profile the part is committed under.
    pub profile: String,
    /// The part's original bytes.
    pub material: Vec<u8>,
    /// For reproducible tests only. Leave it `None` so the SDK draws a fresh
    /// nonce: a chosen nonce can make two commitments comparable.
    pub material_nonce_hex: Option<String>,
}

/// One built part: its record descriptor and its material.
#[derive(Debug, Clone, PartialEq)]
pub struct BuiltAiDecisionPart {
    /// The descriptor that goes into the record.
    pub descriptor: Value,
    /// The part's original bytes.
    pub material: Vec<u8>,
}

/// What a part needs to be opened later. Keep it private.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiDecisionOpening {
    /// The part's profile.
    pub profile: String,
    /// The part's original bytes.
    pub material: Vec<u8>,
    /// The nonce the part was committed with.
    pub material_nonce_hex: String,
    /// The part's commitment, as it appears in the record.
    pub commitment_digest_hex: String,
}

/// A built subject: what to certify, the record, and the openings by part id.
#[derive(Debug, Clone, PartialEq)]
pub struct BuiltAiDecisionSubject {
    /// The subject to pass to the certificate.
    pub subject: SubjectInput,
    /// The decision record.
    pub record: Value,
    /// The openings, keyed by part id. Keep them private.
    pub materials: BTreeMap<String, AiDecisionOpening>,
}

/// The model that decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiModel {
    /// Model id.
    pub id: String,
    /// Provider.
    pub provider: String,
    /// Version, when known.
    pub version: Option<String>,
}

/// Where the decision was observed (`subject.ai-decision/1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObservationScope {
    /// Observed by the client calling the model.
    Client,
    /// Observed inside the runtime that ran the model.
    Runtime,
}

impl ObservationScope {
    /// The value the record carries.
    pub fn as_str(self) -> &'static str {
        match self {
            ObservationScope::Client => "client",
            ObservationScope::Runtime => "runtime",
        }
    }
}

/// A whole decision record before it is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiDecisionInput {
    /// Canonical identifier of the decision.
    pub decision_id: String,
    /// `YYYY-MM-DDTHH:MM:SS.sssZ`.
    pub decided_at: String,
    /// The model.
    pub model: AiModel,
    /// Where the decision was observed.
    pub observation_scope: ObservationScope,
    /// Input parts, in order.
    pub input: Vec<AiDecisionMaterialInput>,
    /// Output parts, in order.
    pub output: Vec<AiDecisionMaterialInput>,
    /// The decision.
    pub decision: String,
    /// Optional string parameters.
    pub parameters: Option<BTreeMap<String, String>>,
    /// Optional string context.
    pub context: Option<BTreeMap<String, String>>,
    /// Optional start, `YYYY-MM-DDTHH:MM:SS.sssZ`.
    pub started_at: Option<String>,
    /// Optional actor.
    pub actor_id: Option<String>,
    /// Optional policy reference.
    pub policy_ref: Option<String>,
}

/// The decision could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AiDecisionError {
    /// A nonce is malformed or repeated.
    #[error("{0}")]
    Nonce(String),
    /// A part or the record fails its profile.
    #[error(transparent)]
    Subject(#[from] SubjectError),
    /// The random source could not be read for a material nonce.
    #[error("no fresh randomness")]
    Randomness(#[from] RandomnessError),
}

fn assert_nonce(value: &str) -> Result<(), AiDecisionError> {
    if capacity_artifacts::canonical::is_lower_hex_64(value) {
        Ok(())
    } else {
        Err(AiDecisionError::Nonce(
            "material_nonce_hex must be 64 lowercase hex characters".into(),
        ))
    }
}

/// Build one salted part without interpreting its material.
pub fn build_ai_decision_part(
    part: &AiDecisionMaterialInput,
) -> Result<BuiltAiDecisionPart, AiDecisionError> {
    let nonce = match &part.material_nonce_hex {
        Some(n) => n.clone(),
        None => generate_nonce_hex()?,
    };
    assert_nonce(&nonce)?;
    let local = subject_local_digest_hex(&part.profile, &part.material)?;
    Ok(BuiltAiDecisionPart {
        descriptor: json!({
            "id": part.id,
            "role": part.role,
            "media_type": part.media_type,
            "profile": part.profile,
            "material_nonce_hex": nonce,
            "commitment_digest_hex": compute_subject_commitment(&nonce, &local),
        }),
        material: part.material.clone(),
    })
}

/// Build and validate a complete `subject.ai-decision/1` subject.
pub fn build_ai_decision_subject(
    input: &AiDecisionInput,
) -> Result<BuiltAiDecisionSubject, AiDecisionError> {
    let model = &input.model;
    let mut used = HashSet::new();
    let mut materials = BTreeMap::new();

    let mut build_side =
        |parts: &[AiDecisionMaterialInput]| -> Result<Vec<Value>, AiDecisionError> {
            let mut out = Vec::with_capacity(parts.len());
            for part in parts {
                let nonce = match &part.material_nonce_hex {
                    Some(n) => {
                        assert_nonce(n)?;
                        if used.contains(n) {
                            return Err(AiDecisionError::Nonce(
                            "material_nonce_hex values must be globally unique across input and output".into(),
                        ));
                        }
                        n.clone()
                    }
                    None => loop {
                        let n = generate_nonce_hex()?;
                        if !used.contains(&n) {
                            break n;
                        }
                    },
                };
                used.insert(nonce.clone());
                let built = build_ai_decision_part(&AiDecisionMaterialInput {
                    material_nonce_hex: Some(nonce.clone()),
                    ..part.clone()
                })?;
                materials.insert(
                    part.id.clone(),
                    AiDecisionOpening {
                        profile: part.profile.clone(),
                        material: built.material,
                        material_nonce_hex: nonce,
                        commitment_digest_hex: built.descriptor["commitment_digest_hex"]
                            .as_str()
                            .unwrap_or_default()
                            .to_owned(),
                    },
                );
                out.push(built.descriptor);
            }
            Ok(out)
        };
    let input_parts = build_side(&input.input)?;
    let output_parts = build_side(&input.output)?;

    let mut model_json = Map::new();
    model_json.insert("id".into(), json!(model.id));
    model_json.insert("provider".into(), json!(model.provider));
    if let Some(v) = &model.version {
        model_json.insert("version".into(), json!(v));
    }
    let mut record = Map::new();
    record.insert("profile".into(), json!(SUBJECT_AI_DECISION));
    record.insert("decision_id".into(), json!(input.decision_id));
    record.insert("decided_at".into(), json!(input.decided_at));
    record.insert("model".into(), Value::Object(model_json));
    record.insert(
        "observation_scope".into(),
        json!(input.observation_scope.as_str()),
    );
    record.insert("input".into(), Value::Array(input_parts));
    record.insert("output".into(), Value::Array(output_parts));
    record.insert("decision".into(), json!(input.decision));
    if let Some(p) = &input.parameters {
        record.insert("parameters".into(), json!(p));
    }
    if let Some(c) = &input.context {
        record.insert("context".into(), json!(c));
    }
    for (key, value) in [
        ("started_at", &input.started_at),
        ("actor_id", &input.actor_id),
        ("policy_ref", &input.policy_ref),
    ] {
        if let Some(v) = value {
            record.insert(key.into(), json!(v));
        }
    }
    let record = Value::Object(record);
    let material = serde_json::to_vec(&record).expect("a JSON value serializes");
    // The record must satisfy its own profile before anything is certified.
    canonical_bytes_for_subject(SUBJECT_AI_DECISION, &material)?;
    Ok(BuiltAiDecisionSubject {
        subject: SubjectInput::material(SUBJECT_AI_DECISION, material),
        record,
        materials,
    })
}
