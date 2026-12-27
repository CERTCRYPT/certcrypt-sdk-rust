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

//! What one emission leaves in the issuer's hands: the signed commitment before
//! it is sent, and the handle that resolves it afterwards.

use capacity_artifacts::capacity_evidence::CapacityEvidence;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::base_certificate::ResolvedCollection;
use crate::wire::{IssueResponse, LooseCommitment};

/// One certificate signed but not yet sent: what `prepare` returns and
/// `submit` consumes.
///
/// Treat it as spent once you hold it. Signing is what consumes the leaf and
/// the operation salt, not sending. In unlinkable mode a prepared commitment
/// that is never submitted leaves its leaf spent for good; in stable mode leaf
/// 0 is reused by design and nothing is lost.
///
/// To retry a failed send, submit this same value again under the same
/// `request_id`. Preparing the same material again signs a second commitment
/// for one certificate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreparedCommitment {
    /// The signed commitment, exactly as it travels.
    pub commitment: LooseCommitment,
    /// The signed base certificate. Needed for the handle after the submit and
    /// to verify the emission offline against the original material.
    pub base_certificate: Value,
    /// The authorization this commitment was signed under. Every member of one
    /// submission set shares it.
    pub authorization_id: String,
    /// The leaf that signed it, so the no-reuse invariant can be audited.
    pub leaf_index: u64,
    /// The collection subjects built for this certificate, in subject order.
    /// The same values travel signed inside `base_certificate`; keep this or
    /// the certificate, because neither can be recomputed without the complete
    /// ordered leaf set and the certificate nonce.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collections: Vec<ResolvedCollection>,
}

/// A serializable handle of one emission.
///
/// Persist it and resolve it later to check settlement and build the
/// verification package, without emitting again. It carries what the node
/// never returns (the capacity evidence, whose digest is `independence_ref` and
/// locates the commitment in the proof, and the base certificate), so a later
/// process, even after a restart, can finish from the handle alone.
///
/// It holds no secret (the capacity evidence is public), so it can be stored
/// next to the certificate. Its serialized form may gain fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmissionHandle {
    /// The node's id for the operation.
    pub operation_id: String,
    /// The service's id for it, when the node reported one at submit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_operation_id: Option<String>,
    /// The capacity-evidence digest: the identifier that outlives the node.
    pub independence_ref: String,
    /// The member's position in the submit call. Not used to build the
    /// inclusion proof: the commitment is located there by its own id, the
    /// digest of `capacity_evidence`.
    pub commitment_index: u64,
    /// The capacity evidence the issuer signed.
    pub capacity_evidence: CapacityEvidence,
    /// The signed base certificate.
    pub base_certificate: Value,
    /// The collection subjects built for this certificate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collections: Vec<ResolvedCollection>,
}

/// The part of a lost handle the service can return for a settled emission.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecoveryFragment {
    /// The node's id for the operation.
    pub operation_id: String,
    /// The capacity-evidence digest.
    pub independence_ref: String,
    /// The member's position; absent while the emission has not settled.
    #[serde(default)]
    pub commitment_index: Option<u64>,
    /// The capacity evidence the issuer signed.
    pub capacity_evidence: CapacityEvidence,
}

/// A fragment of an emission that has not settled cannot become a handle.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "cannot rebuild an EmissionHandle from a partial fragment: commitment_index is absent, \
     which means the emission has not settled and no package can be built yet. Poll until \
     it settles, then recover again; never substitute a placeholder index"
)]
pub struct PartialFragmentError;

impl EmissionHandle {
    /// Rebuild a lost handle by joining a recovered fragment with the half only
    /// the issuer holds.
    ///
    /// The service never received the base certificate (only its digest crossed
    /// the boundary) and never saw the collection descriptors, which travel
    /// inside that certificate. So recovery is a join, not a download: an
    /// issuer that lost both the handle and the certificate cannot rebuild the
    /// emission from any endpoint, by design.
    ///
    /// A fragment without `commitment_index` is refused: call this only for an
    /// emission that has settled.
    pub fn from_recovery(
        fragment: RecoveryFragment,
        base_certificate: Value,
        collections: Vec<ResolvedCollection>,
        upstream_operation_id: Option<String>,
    ) -> Result<Self, PartialFragmentError> {
        let commitment_index = fragment.commitment_index.ok_or(PartialFragmentError)?;
        Ok(Self {
            operation_id: fragment.operation_id,
            upstream_operation_id,
            independence_ref: fragment.independence_ref,
            commitment_index,
            capacity_evidence: fragment.capacity_evidence,
            base_certificate,
            collections,
        })
    }
}

/// What a submit returns: the node's response and one handle per prepared
/// commitment, in the order they were passed in.
#[derive(Debug, Clone, PartialEq)]
pub struct SubmitResult {
    /// The node's response.
    pub response: IssueResponse,
    /// One handle per submitted commitment, index-aligned with the input.
    pub handles: Vec<EmissionHandle>,
}

/// Failure to read or write a portable emission handle.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HandleError {
    /// A required identifier, index or artifact is invalid.
    #[error("invalid emission handle")]
    Invalid,
    /// The JSON representation does not match the handle format.
    #[error("invalid emission handle JSON: {0}")]
    Json(#[from] serde_json::Error),
}

impl EmissionHandle {
    fn check_portable(&self) -> Result<(), HandleError> {
        if self.operation_id.is_empty()
            || self.independence_ref.is_empty()
            || self.commitment_index >= crate::MAX_SUBMISSION_SET_MEMBERS as u64
            || !self.base_certificate.is_object()
            || self.collections.iter().any(|c| !c.descriptor.is_object())
        {
            return Err(HandleError::Invalid);
        }
        Ok(())
    }
}

/// Read a portable JSON handle. Parsing does not verify a certificate.
pub fn import_emission_handle(data: Value) -> Result<EmissionHandle, HandleError> {
    if data
        .get("upstream_operation_id")
        .is_some_and(Value::is_null)
    {
        return Err(HandleError::Invalid);
    }
    let handle: EmissionHandle = serde_json::from_value(data)?;
    handle.check_portable()?;
    Ok(handle)
}

/// Export a portable JSON handle, including the collection openings.
pub fn export_emission_handle(handle: &EmissionHandle) -> Result<Value, HandleError> {
    handle.check_portable()?;
    Ok(serde_json::to_value(handle)?)
}
