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

//! Types an integrator imports from this crate alone.

use certcrypt::{IssuerKey, P256SigningKey};

#[test]
fn an_issuer_key_imports_a_p256_key_built_from_the_reexported_type() {
    let p256 = P256SigningKey::from_slice(&[0x11; 32]).expect("a valid scalar");
    let key =
        IssuerKey::from_components("issuer:test", p256, &[0x22; 32]).expect("valid components");
    assert_eq!(key.id, "issuer:test");
}

#[test]
fn the_sdk_and_the_protocol_core_export_the_same_key_type() {
    let core: capacity_verify::P256SigningKey =
        capacity_verify::ecdsa_p256::signing_key_from_seed(&[0x33; 32]);
    let sdk: P256SigningKey = core.clone();
    let a = IssuerKey::from_components("issuer:a", core, &[0x44; 32]).expect("valid");
    let b = IssuerKey::from_components("issuer:a", sdk, &[0x44; 32]).expect("valid");
    assert_eq!(a.id, b.id);
    assert_eq!(a.p256().to_bytes(), b.p256().to_bytes());
}
