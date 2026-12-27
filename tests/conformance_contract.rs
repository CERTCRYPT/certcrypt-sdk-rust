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

//! The contract checkout is the version this SDK is held to.

mod common;

#[test]
fn the_contract_is_the_expected_version() {
    let Some(fixtures) = common::fixtures() else {
        return;
    };
    let path = fixtures.join("../VERSION");
    let version = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    // CERTCRYPT_ALLOW_CONFORMANCE_VERSION_MISMATCH=1 still requires the contract
    // but tolerates another version, for whoever is adopting a new one.
    if std::env::var("CERTCRYPT_ALLOW_CONFORMANCE_VERSION_MISMATCH").as_deref() == Ok("1")
        && version.trim() != common::EXPECTED_CONTRACT_VERSION
    {
        eprintln!(
            "WARNING: conformance contract {} is not the expected {}",
            version.trim(),
            common::EXPECTED_CONTRACT_VERSION
        );
        return;
    }
    assert_eq!(
        version.trim(),
        common::EXPECTED_CONTRACT_VERSION,
        "the conformance checkout is not the contract version this SDK claims"
    );
}
