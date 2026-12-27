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

//! RFC 8785 JSON Canonicalization Scheme: the byte form every signature in the
//! protocol is computed over, from the protocol crates.

use serde::Serialize;

/// The value could not be canonicalized.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("JCS: {0}")]
pub struct JcsError(pub String);

/// RFC 8785 bytes of `value`.
pub fn jcs_canonicalize_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, JcsError> {
    capacity_artifacts::canonical::canonicalize(value).map_err(|e| JcsError(e.to_string()))
}

/// RFC 8785 form of `value`, as a string.
pub fn jcs_canonicalize_string<T: Serialize>(value: &T) -> Result<String, JcsError> {
    String::from_utf8(jcs_canonicalize_bytes(value)?).map_err(|e| JcsError(e.to_string()))
}
