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

//! `collection.merkle-sha3-256/1`, the collection fold, issuer side.
//!
//! ```text
//! leaf_preimage = utf8("CERTCRYPT:collection.merkle-sha3-256/1:leaf")
//!     || u64be(len(salt))           || salt
//!     || u64be(len(leaf_profile))   || leaf_profile
//!     || u64be(len(leaf_canonical)) || leaf_canonical
//! node_preimage = utf8("CERTCRYPT:collection.merkle-sha3-256/1:node") || L || R
//! ```
//!
//! One leaf is its own root; otherwise pairs fold left to right and a lone
//! right-edge hash is promoted unchanged until one remains. An empty tree is
//! invalid.
//!
//! The salt is the certificate anchor's `nonce_hex` as ASCII bytes, so the same
//! leaf set yields a different root in every operation, and leaf hashes can
//! travel in a `verification_package` without becoming stable identifiers of
//! content. The length prefixes stop two different leaf sets from sharing a
//! preimage.
//!
//! This is NOT the holder key-set tree (`capacity_artifacts::merkle`, single
//! byte 0x00/0x01 prefixes). The two are different constructions over the same
//! digest and are not interchangeable.

use serde_json::{json, Value};

use crate::digest::digest_hex_bytes;
use crate::subject::{canonical_bytes_for_subject, SubjectError};

/// The scheme identifier carried in the collection descriptor.
pub const COLLECTION_MERKLE_SCHEME: &str = "collection.merkle-sha3-256/1";

const LEAF_TAG: &[u8] = b"CERTCRYPT:collection.merkle-sha3-256/1:leaf";
const NODE_TAG: &[u8] = b"CERTCRYPT:collection.merkle-sha3-256/1:node";

/// Why a collection could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CollectionError {
    /// No salt: it would reproduce the unsalted construction, a root stable
    /// across operations, which is what the salt exists to prevent.
    #[error("collection.merkle-sha3-256/1: a non-empty collection salt is required")]
    EmptySalt,
    /// A collection has at least one leaf.
    #[error("collection.merkle-sha3-256/1: empty tree is invalid")]
    Empty,
    /// The leaf index is outside the tree.
    #[error("leaf index {0} out of range")]
    IndexOutOfRange(usize),
    /// A hash is not 64 lowercase hex characters.
    #[error("not a SHA3-256 hex digest: {0:?}")]
    BadHash(String),
    /// A leaf has no canonical bytes under its declared profile.
    #[error("leaf {index}: {source}")]
    Leaf {
        /// The leaf's position.
        index: usize,
        /// Why it failed.
        source: SubjectError,
    },
}

/// `leaf_hash` of one leaf, as lowercase hex.
pub fn collection_leaf_hash(
    collection_salt: &[u8],
    leaf_profile: &str,
    leaf_canonical_bytes: &[u8],
) -> Result<String, CollectionError> {
    if collection_salt.is_empty() {
        return Err(CollectionError::EmptySalt);
    }
    let mut pre = Vec::with_capacity(
        LEAF_TAG.len()
            + 24
            + collection_salt.len()
            + leaf_profile.len()
            + leaf_canonical_bytes.len(),
    );
    pre.extend_from_slice(LEAF_TAG);
    for part in [
        collection_salt,
        leaf_profile.as_bytes(),
        leaf_canonical_bytes,
    ] {
        pre.extend_from_slice(&(part.len() as u64).to_be_bytes());
        pre.extend_from_slice(part);
    }
    Ok(digest_hex_bytes(&pre))
}

fn decode32(h: &str) -> Result<[u8; 32], CollectionError> {
    if !capacity_artifacts::canonical::is_lower_hex_64(h) {
        return Err(CollectionError::BadHash(h.to_owned()));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(h, &mut out).map_err(|_| CollectionError::BadHash(h.to_owned()))?;
    Ok(out)
}

/// `node_hash` of two child hashes (lowercase hex in and out).
pub fn collection_node_hash(left_hex: &str, right_hex: &str) -> Result<String, CollectionError> {
    let mut pre = Vec::with_capacity(NODE_TAG.len() + 64);
    pre.extend_from_slice(NODE_TAG);
    pre.extend_from_slice(&decode32(left_hex)?);
    pre.extend_from_slice(&decode32(right_hex)?);
    Ok(digest_hex_bytes(&pre))
}

fn fold_once(level: &[String]) -> Result<Vec<String>, CollectionError> {
    level
        .chunks(2)
        .map(|pair| match pair {
            [l, r] => collection_node_hash(l, r),
            [lone] => Ok(lone.clone()),
            _ => unreachable!(),
        })
        .collect()
}

/// The collection root over leaf hashes in leaf order.
pub fn collection_merkle_root(leaf_hashes: &[String]) -> Result<String, CollectionError> {
    if leaf_hashes.is_empty() {
        return Err(CollectionError::Empty);
    }
    let mut level = leaf_hashes.to_vec();
    while level.len() > 1 {
        level = fold_once(&level)?;
    }
    Ok(level.remove(0))
}

/// Sibling path of one leaf, bottom-up. A lone right-edge node of an odd level is
/// promoted unchanged and contributes NO sibling.
pub fn collection_inclusion_proof(
    leaf_hashes: &[String],
    leaf_index: usize,
) -> Result<Vec<String>, CollectionError> {
    if leaf_index >= leaf_hashes.len() {
        return Err(CollectionError::IndexOutOfRange(leaf_index));
    }
    let mut siblings = Vec::new();
    let mut level = leaf_hashes.to_vec();
    let mut idx = leaf_index;
    while level.len() > 1 {
        let lone = idx == level.len() - 1 && !level.len().is_multiple_of(2);
        if !lone {
            siblings.push(if idx.is_multiple_of(2) {
                level[idx + 1].clone()
            } else {
                level[idx - 1].clone()
            });
        }
        level = fold_once(&level)?;
        idx /= 2;
    }
    Ok(siblings)
}

/// One leaf: the profile it is declared under and its raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionLeafInput {
    /// The leaf's subject profile.
    pub profile: String,
    /// The leaf's raw bytes, canonicalized under `profile` before hashing.
    pub data: Vec<u8>,
}

/// A built collection: the descriptor the certificate carries, with the leaf
/// hashes inside it, and those leaf hashes in order. Proving that an element
/// belongs to the collection still requires holding that element.
#[derive(Debug, Clone, PartialEq)]
pub struct BuiltCollection {
    /// The four-member descriptor, ready to canonicalize as the subject value.
    pub descriptor: Value,
    /// Leaf hashes in leaf order, the same values the descriptor's leaves carry.
    pub leaf_hashes: Vec<String>,
}

/// Build a collection subject from its ordered leaves.
///
/// The salt is the certificate's own nonce, so the root exists only once that
/// nonce does: collections are built during issuance. Each leaf is canonicalized
/// under its OWN declared profile, as the verifier does when it recomputes the
/// root, which is why the profile travels signed inside the descriptor.
pub fn build_collection(
    collection_salt: &[u8],
    leaves: &[CollectionLeafInput],
) -> Result<BuiltCollection, CollectionError> {
    if leaves.is_empty() {
        return Err(CollectionError::Empty);
    }
    let leaf_hashes = leaves
        .iter()
        .enumerate()
        .map(|(index, leaf)| {
            let canonical = canonical_bytes_for_subject(&leaf.profile, &leaf.data)
                .map_err(|source| CollectionError::Leaf { index, source })?;
            collection_leaf_hash(collection_salt, &leaf.profile, &canonical)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let descriptor = json!({
        "commitment_scheme": COLLECTION_MERKLE_SCHEME,
        "root": collection_merkle_root(&leaf_hashes)?,
        "declared_cardinality": leaves.len().to_string(),
        "leaves": leaves.iter().zip(&leaf_hashes).map(|(leaf, h)| json!({
            "profile": leaf.profile,
            "commitment_digest_hex": h,
        })).collect::<Vec<_>>(),
    });
    Ok(BuiltCollection {
        descriptor,
        leaf_hashes,
    })
}
