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

//! What an issuer persists between runs: the leaves it has spent and,
//! optionally, its Level-1 binding.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::capacity_evidence::SignedLevel1;

/// An error from a store the deployment supplies.
pub type StoreError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Persistent, monotone leaf allocator for the unlinkable mode.
///
/// Each call returns an index never handed out before, and the bookkeeping
/// survives restarts. Handing the same leaf to two commitments makes them
/// linkable by key, which is what the unlinkable mode exists to prevent, and
/// no verifier can detect it.
///
/// There is no `release`: a leaf signed for and never sent stays spent, because
/// recycling it would bring back the reuse a verifier cannot detect.
pub trait LeafStore: Send + Sync {
    /// The next unused leaf index.
    fn next_leaf(&self) -> Result<u64, StoreError>;
}

/// An in-memory leaf store. Not persistent.
///
/// For tests and single-run programs only. It restarts at zero, so a process
/// that restarts with it reuses every leaf it already handed out.
#[derive(Debug, Default)]
pub struct InMemoryLeafStore {
    cursor: AtomicU64,
}

impl InMemoryLeafStore {
    /// A store whose first leaf is 0.
    pub fn new() -> Self {
        Self::default()
    }
}

impl LeafStore for InMemoryLeafStore {
    fn next_leaf(&self) -> Result<u64, StoreError> {
        Ok(self.cursor.fetch_add(1, Ordering::SeqCst))
    }
}

/// What a binding store keeps: the binding and the two identifiers activation
/// bound to it. All public values.
///
/// The identifiers are learned at activation and are the ones emission uses, so
/// a store that kept only the binding would leave the issuer unable to emit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingStoreEntry {
    /// The Level-1 binding.
    pub binding: SignedLevel1,
    /// The holder emission is attributed to.
    pub holder_id: String,
    /// The capacity pool.
    pub pool_id: String,
}

/// Optional persistence for the Level-1 binding.
///
/// A cache that saves the activation round-trip at start, never a requirement
/// for correctness: with the integration key and the seed, the issuer activates
/// again by itself, and presenting the key against the same root is an
/// idempotent replay. A failing store costs one extra request, never an error.
///
/// There is no default implementation: where the binding lives is the
/// deployment's decision.
pub trait BindingStore: Send + Sync {
    /// The stored entry, if any.
    fn load(&self) -> Result<Option<BindingStoreEntry>, StoreError>;
    /// Store `entry`, replacing any earlier one.
    fn save(&self, entry: &BindingStoreEntry) -> Result<(), StoreError>;
}
