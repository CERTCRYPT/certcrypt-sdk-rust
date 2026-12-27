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

//! SHA3-256, the digest under every commitment in the protocol.
//!
//! FIPS 202 SHA-3, not Keccak: the two pad differently and give different
//! digests for the same input.

use sha3::{Digest, Sha3_256};

/// SHA3-256 of `data`, as raw bytes.
pub fn digest_bytes(data: &[u8]) -> [u8; 32] {
    Sha3_256::digest(data).into()
}

/// SHA3-256 of `data`, as lowercase hex.
pub fn digest_hex_bytes(data: &[u8]) -> String {
    hex::encode(digest_bytes(data))
}

/// SHA3-256 of `text` encoded as UTF-8, as lowercase hex.
pub fn digest_hex_text(text: &str) -> String {
    digest_hex_bytes(text.as_bytes())
}
