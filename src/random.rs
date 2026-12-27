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

//! The operating system's random source, read in one place.
//!
//! Nonces, salts, request ids, authentication challenges and development
//! seeds all come from here. When the source cannot be read, the caller gets a
//! [`RandomnessError`] in place of the value that needed it.

/// The operating system's random source could not be read.
///
/// The operation that needed the randomness produced nothing in its place: no
/// nonce, salt, request id or challenge is ever substituted. What came before
/// that operation stands:
///
/// - [`Issuer::prepare`](crate::Issuer::prepare) draws every random input
///   before it reserves a leaf, so a failure there reserves none and signs
///   nothing.
/// - A submission that cannot fix its request id or sign its first attempt
///   sends nothing.
/// - A submission that cannot sign a retry stops retrying, but its earlier
///   attempts were already sent and may have been accepted. The error says so
///   through [`NodeError::request_sent`](crate::NodeError::request_sent) and
///   carries the request id to reconcile with; do not prepare the same
///   material again.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the operating system's random source is unavailable: {reason}")]
#[non_exhaustive]
pub struct RandomnessError {
    reason: String,
}

impl RandomnessError {
    /// Why the source could not be read, as the operating system reported it.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// Fill `buf` from the operating system's CSPRNG.
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), RandomnessError> {
    #[cfg(test)]
    if fault::is_active() {
        return Err(RandomnessError {
            reason: "simulated failure".into(),
        });
    }
    getrandom::getrandom(buf).map_err(|e| RandomnessError {
        reason: e.to_string(),
    })
}

/// Make the random source unavailable to the current thread, for tests.
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::Cell;

    thread_local! {
        static UNAVAILABLE: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn is_active() -> bool {
        UNAVAILABLE.with(Cell::get)
    }

    /// The source stays unavailable on this thread until the guard drops.
    #[must_use]
    pub(crate) struct Unavailable(());

    /// Set the state directly, for a test double that must change it mid-call.
    pub(crate) fn set(unavailable: bool) {
        UNAVAILABLE.with(|u| u.set(unavailable));
    }

    pub(crate) fn unavailable() -> Unavailable {
        UNAVAILABLE.with(|u| u.set(true));
        Unavailable(())
    }

    impl Drop for Unavailable {
        fn drop(&mut self) {
            UNAVAILABLE.with(|u| u.set(false));
        }
    }
}
