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

//! The `commitment_id → subtree_root` inclusion proof.
//!
//! A verifier derives it from data already in the `independence_proof`
//! (`consumed_commitment_ids` and `subtree_root`); the SDK assembles it so an
//! issuer can build a complete `verification_package`.
//!
//! The leaf preimage is the one place the usual rule is inverted: it is JSON in
//! declared field order, `{"v":…,"commitment_id":…}`, not RFC 8785. Sorting the
//! keys would change every leaf hash. The protocol crates build it.

use capacity_artifacts::merkle::{compute_leaf_hash, compute_merkle_root};
use capacity_artifacts::settlement::{
    build_commitment_inclusion_proof as build, compute_subtree_root,
};
pub use capacity_artifacts::settlement::{CommitmentInclusionProof, COMMITMENT_LEAF_VERSION};

/// The proof cannot be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InclusionError {
    /// There is no commitment to include.
    #[error("a commitment inclusion proof requires at least one commitment id")]
    Empty,
    /// The index is outside the list.
    #[error("commitment_index {index} out of range ({len} commitments)")]
    OutOfRange {
        /// The index asked for.
        index: usize,
        /// How many commitments there are.
        len: usize,
    },
    /// The leaf preimage could not be serialized.
    #[error("{0}")]
    Encoding(String),
}

fn check(commitment_ids: &[String], index: Option<usize>) -> Result<(), InclusionError> {
    if commitment_ids.is_empty() {
        return Err(InclusionError::Empty);
    }
    match index {
        Some(index) if index >= commitment_ids.len() => Err(InclusionError::OutOfRange {
            index,
            len: commitment_ids.len(),
        }),
        _ => Ok(()),
    }
}

/// The proof for one commitment. `commitment_ids` is in the order the
/// independence proof carries it; a re-sorted list gives a proof that verifies
/// against nothing.
pub fn build_commitment_inclusion_proof(
    commitment_ids: &[String],
    commitment_index: usize,
) -> Result<CommitmentInclusionProof, InclusionError> {
    check(commitment_ids, Some(commitment_index))?;
    build(commitment_ids, commitment_index).map_err(|e| InclusionError::Encoding(e.to_string()))
}

/// The subtree root over the accepted commitments, for a self-check.
pub fn commitment_subtree_root(commitment_ids: &[String]) -> Result<String, InclusionError> {
    check(commitment_ids, None)?;
    let (root, leaves) = compute_subtree_root(commitment_ids)
        .map_err(|e| InclusionError::Encoding(e.to_string()))?;
    debug_assert_eq!(root, compute_merkle_root(&leaves));
    Ok(root)
}

/// `SHA3-256(0x00 || {"v":"ccab1-commit","commitment_id":…})`, the preimage in
/// declared field order.
pub fn commitment_leaf_hash(commitment_id: &str) -> String {
    // Written member by member: a JSON map would sort the keys and put
    // commitment_id first.
    let bytes = format!(
        "{{\"v\":{},\"commitment_id\":{}}}",
        serde_json::to_string(COMMITMENT_LEAF_VERSION).expect("a string serializes"),
        serde_json::to_string(commitment_id).expect("a string serializes"),
    );
    compute_leaf_hash(bytes.as_bytes())
}
