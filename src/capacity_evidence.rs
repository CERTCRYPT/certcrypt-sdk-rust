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

//! Zero-data capacity evidence, issuer side.
//!
//! The issuer projects its stable identifiers (holder, pool, authorization) to
//! operation-scoped pseudonyms, signs the projected commitment with a disclosed
//! per-operation leaf key, and carries the pre-signed Level-1 anchor verbatim.
//! The stable identifiers never appear in the evidence, so they never reach a
//! verifier: that is what "zero-data" means here.
//!
//! Two byte forms live here and must not be mixed:
//!
//! - the projected commitment's **signing bytes** are its fields in declared
//!   order (not RFC 8785): that is what the leaf key signs;
//! - the **evidence digest** is SHA3-256 of the RFC 8785 form: that is what the
//!   independence proof binds.
//!
//! Both come from the protocol crates' types, so the field order is the one the
//! verifier reconstructs.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use capacity_artifacts::capacity_evidence::{
    CapacityEvidence, ProjectedAuthorization, ProjectedCommitment, ZERO_DATA_PROFILE,
};
use capacity_artifacts::composite_sig::CompositeSignatureWire;
use capacity_artifacts::pseudonym::{derive, Domain};
pub use capacity_artifacts::submission_set::MAX_SUBMISSION_SET_MEMBERS;
use capacity_artifacts::Level1AuthorizationBinding;
use capacity_verify::holder_keyset::HolderKeySet;
use capacity_verify::mldsa;
use serde::{Deserialize, Serialize};

/// The projected commitment's version.
pub const COMMITMENT_VERSION: &str = "capacity.commitment/1";

/// Why evidence could not be assembled.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EvidenceError {
    /// The key set is not the one the Level-1 authorization commits to. The
    /// verifier's membership check would fail anyway; failing here names why.
    #[error(
        "key set root ({actual}) does not match the authorized holder_key_set_root ({authorized})"
    )]
    RootMismatch {
        /// The key set's root.
        actual: String,
        /// The root the Level-1 binding authorizes.
        authorized: String,
    },
    /// The leaf index is outside the key set.
    #[error("leaf_index {0} out of range for the key set")]
    LeafOutOfRange(usize),
    /// Signing failed.
    #[error("signing failed: {0}")]
    Signing(String),
    /// A submission set has at least one member.
    #[error("a submission set must carry at least one member; an empty set has nothing to close over (submission-set/1)")]
    EmptySet,
    /// A submission set is over the member cap; it is rejected as a whole.
    #[error("submission set exceeds the maximum of {MAX_SUBMISSION_SET_MEMBERS} members (got {0}); the set is rejected as a whole (submission-set/1)")]
    SetTooLarge(usize),
}

/// The Level-1 authorization the issuer received, signed by the system domain.
/// Carried verbatim into every evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedLevel1 {
    /// The binding the system domain signed.
    pub level1_binding: Level1AuthorizationBinding,
    /// Its composite signature.
    pub level1_signature: CompositeSignatureWire,
}

/// The identifiers the issuer holds privately and projects to pseudonyms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StableIdentifiers {
    /// The capacity holder.
    pub holder_id: String,
    /// The capacity pool.
    pub pool_id: String,
    /// The authorization.
    pub authorization_id: String,
}

/// What one evidence commits to.
#[derive(Debug, Clone)]
pub struct EvidenceParams<'a> {
    /// The Level-1 authorization, verbatim.
    pub signed_level1: &'a SignedLevel1,
    /// `SHA3-256(JCS(certificate))` of the certificate this evidence pays for.
    pub certificate_commitment_digest: String,
    /// The capacity consumed, as a canonical decimal string.
    pub consumed_quantity: String,
    /// Declared effective units: `"1"` for a plain subject, the
    /// `declared_cardinality` for a collection.
    pub declared_effective_units: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub issued_at: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`, from the rules domain's TTL.
    pub expires_at: String,
    /// The identifiers to project.
    pub stable: &'a StableIdentifiers,
    /// The issuer's operation-key tree.
    pub key_set: &'a HolderKeySet,
    /// The leaf that signs. MUST NOT be reused across commitments.
    pub leaf_index: usize,
    /// A fresh public salt. MUST be unique per operation.
    pub operation_salt: &'a [u8],
}

/// The bytes the leaf key signs: the projected commitment's fields in declared
/// order.
pub fn projected_commitment_signing_bytes(pc: &ProjectedCommitment) -> Vec<u8> {
    pc.signing_bytes()
}

/// The evidence digest the independence proof binds: SHA3-256 of RFC 8785.
pub fn evidence_digest_hex(evidence: &CapacityEvidence) -> String {
    evidence.evidence_digest_hex()
}

/// The `submission-set/1` member bound, inclusive; an empty set is refused too.
///
/// A fail-fast guard, not a security boundary: it refuses an oversized set
/// before any leaf is spent or any request sent. The node and the service
/// enforce the same bound.
pub fn assert_submission_set_within_bound(member_count: usize) -> Result<(), EvidenceError> {
    match member_count {
        0 => Err(EvidenceError::EmptySet),
        n if n > MAX_SUBMISSION_SET_MEMBERS => Err(EvidenceError::SetTooLarge(n)),
        _ => Ok(()),
    }
}

/// Assemble zero-data capacity evidence for one commitment.
///
/// Neither non-reuse invariant (`leaf_index`, `operation_salt`) can be enforced
/// here: this function remembers no earlier operation. Reusing either makes two
/// commitments linkable.
pub fn assemble_evidence(p: &EvidenceParams<'_>) -> Result<CapacityEvidence, EvidenceError> {
    let binding = &p.signed_level1.level1_binding;
    if p.key_set.root() != binding.holder_key_set_root {
        return Err(EvidenceError::RootMismatch {
            actual: p.key_set.root().to_owned(),
            authorized: binding.holder_key_set_root.clone(),
        });
    }
    let salt = p.operation_salt;
    let holder_pseudonym = derive(salt, Domain::Holder, &p.stable.holder_id);
    let pool_pseudonym = derive(salt, Domain::Pool, &p.stable.pool_id);
    let authorization_pseudonym = derive(salt, Domain::Authorization, &p.stable.authorization_id);

    let projected_commitment = ProjectedCommitment {
        commitment_version: COMMITMENT_VERSION.into(),
        system_id: binding.system_id.clone(),
        system_root_fingerprint: binding.system_root_fingerprint.clone(),
        rules_version: binding.rules_version.clone(),
        authorization_pseudonym: authorization_pseudonym.clone(),
        holder_pseudonym: holder_pseudonym.clone(),
        pool_pseudonym,
        certificate_commitment_digest: p.certificate_commitment_digest.clone(),
        consumed_quantity: p.consumed_quantity.clone(),
        declared_effective_units: p.declared_effective_units.clone(),
        issued_at: p.issued_at.clone(),
        expires_at: p.expires_at.clone(),
    };
    let key = p
        .key_set
        .key(p.leaf_index)
        .ok_or(EvidenceError::LeafOutOfRange(p.leaf_index))?;
    let signature = mldsa::sign_detached(&key.secret_key, &projected_commitment.signing_bytes())
        .map_err(|e| EvidenceError::Signing(format!("{e:?}")))?;
    let disclosure = p
        .key_set
        .disclosure(p.leaf_index)
        .ok_or(EvidenceError::LeafOutOfRange(p.leaf_index))?;

    let projected_authorization = ProjectedAuthorization {
        system_id: binding.system_id.clone(),
        rules_version: binding.rules_version.clone(),
        system_root_fingerprint: binding.system_root_fingerprint.clone(),
        authorized_role: binding.authorized_role.clone(),
        authorization_issuer_kid: binding.authorization_issuer_kid.clone(),
        valid_from: binding.valid_from.clone(),
        valid_until: binding.valid_until.clone(),
        holder_key_set_root: binding.holder_key_set_root.clone(),
        level1_binding: binding.clone(),
        level1_signature: p.signed_level1.level1_signature.clone(),
        authorization_pseudonym,
        holder_pseudonym,
    };
    Ok(CapacityEvidence {
        profile: ZERO_DATA_PROFILE.into(),
        operation_salt_hex: hex::encode(salt),
        projected_authorization,
        projected_commitment,
        operation_key: disclosure,
        commitment_signature_b64: B64.encode(signature),
    })
}
