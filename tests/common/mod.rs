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

//! Where the conformance vectors are, and what their absence means.
//!
//! The vectors live in certcrypt-conformance and are not copied here: the
//! contract is versioned on its own and a copy would drift. Tests find it in
//! `$CERTCRYPT_CONFORMANCE_FIXTURES_DIR` or in a checkout next to this
//! repository. When it is absent they FAIL: a parity test that cannot see the
//! contract verifies nothing, and a green run would claim otherwise. Setting
//! `CERTCRYPT_ALLOW_MISSING_CONFORMANCE=1` turns that into a skip, for a
//! contributor who knows the parity half did not run; never for CI or a release.

#![allow(dead_code)]

use std::path::PathBuf;

use serde_json::Value;

/// The contract version this SDK is held to. Raising it is the deliberate act of
/// adopting a new contract.
pub const EXPECTED_CONTRACT_VERSION: &str = "1.0.0";

const ENV_FIXTURES_DIR: &str = "CERTCRYPT_CONFORMANCE_FIXTURES_DIR";
const ENV_ALLOW_MISSING: &str = "CERTCRYPT_ALLOW_MISSING_CONFORMANCE";

/// The `fixtures` directory of the contract, or `None` when it is absent and
/// the caller acknowledged running without it. Panics otherwise.
pub fn fixtures() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var(ENV_FIXTURES_DIR) {
        return Some(PathBuf::from(dir));
    }
    let sibling =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../certcrypt-conformance/fixtures");
    if sibling.is_dir() {
        return Some(sibling);
    }
    if std::env::var(ENV_ALLOW_MISSING).as_deref() == Ok("1") {
        eprintln!(
            "WARNING: conformance vectors not found and {ENV_ALLOW_MISSING}=1: parity NOT checked"
        );
        return None;
    }
    panic!(
        "conformance contract not found: set ${ENV_FIXTURES_DIR}, check out certcrypt-conformance          next to this repository, or set {ENV_ALLOW_MISSING}=1 to acknowledge running without it"
    );
}

/// The `fixtures/primitives` directory, under the same rule as [`fixtures`].
pub fn primitives() -> Option<PathBuf> {
    fixtures().map(|f| f.join("primitives"))
}

/// A primitive family's `vectors.json`.
pub fn load(family: &str) -> Option<Value> {
    load_file(family, "vectors.json")
}

/// One file of a primitive family, parsed.
pub fn load_file(family: &str, file: &str) -> Option<Value> {
    let path = primitives()?.join(family).join(file);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    Some(serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
}

/// `value[key]` as a string, or a panic naming the key.
pub fn s<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("vector field {key:?} is not a string"))
}

/// `value[key]` as an array, or a panic naming the key.
pub fn arr<'a>(value: &'a Value, key: &str) -> &'a Vec<Value> {
    value[key]
        .as_array()
        .unwrap_or_else(|| panic!("vector field {key:?} is not an array"))
}
