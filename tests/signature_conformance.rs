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

//! Deterministic ECDSA P-256 and the composite message M', against
//! `ecdsa-p256-deterministic` and `composite-m-prime`.
//!
//! Any valid low-s signature verifies, so a nonce divergence never fails a
//! verification: only these byte vectors catch it.

mod common;

use capacity_verify::composite::{composite_m_prime, composite_sign_p256};
use capacity_verify::ecdsa_p256;
use certcrypt::digest::digest_hex_bytes;
use certcrypt::keys::{scalar_from_seed_material, IssuerKey, MasterSeed};
use p256::ecdsa::SigningKey;
use serde_json::Value;

fn key_for(keys: &Value, name: &str) -> SigningKey {
    let entry = &keys[name];
    let scalar: [u8; 32] = hex::decode(common::s(entry, "scalar_hex"))
        .unwrap()
        .try_into()
        .unwrap();
    // Where the vector names the seed the scalar came from, the SDK's own
    // derivation must reach the same scalar.
    if let Some(seed) = entry["master_seed_hex"].as_str() {
        let mut pre = hex::decode(seed).unwrap();
        pre.extend_from_slice(b"issuer-cert-key/p256");
        let material: [u8; 32] = hex::decode(digest_hex_bytes(&pre))
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(scalar_from_seed_material(&material), scalar, "{name}");
        let derived = IssuerKey::derive(&MasterSeed::from_hex(seed).unwrap(), "k").unwrap();
        assert_eq!(
            derived.pub_p256_b64,
            common::s(entry, "expected_pub_p256_b64"),
            "{name}"
        );
    }
    let sk = SigningKey::from_bytes(&scalar.into()).unwrap();
    use base64::Engine as _;
    assert_eq!(
        base64::engine::general_purpose::STANDARD.encode(ecdsa_p256::public_key_sec1(&sk, false)),
        common::s(entry, "expected_pub_p256_b64"),
        "{name}"
    );
    sk
}

#[test]
fn deterministic_ecdsa_signatures_match() {
    let Some(v) = common::load("ecdsa-p256-deterministic") else {
        return;
    };
    let vectors = common::arr(&v, "vectors");
    assert!(!vectors.is_empty());
    for vector in vectors {
        let name = common::s(vector, "name");
        let sk = key_for(&v["keys"], common::s(vector, "key"));
        let message = hex::decode(common::s(vector, "message_hex")).unwrap();
        assert_eq!(
            digest_hex_bytes(&message),
            common::s(vector, "expected_prehash_sha3_256_hex"),
            "{name}"
        );
        let sig = ecdsa_p256::sign_raw_rs_64(&sk, &message);
        assert_eq!(
            hex::encode(sig),
            common::s(vector, "expected_sig_hex"),
            "{name}"
        );
    }
}

#[test]
fn the_composite_ecdsa_component_matches_on_the_wire() {
    let Some(v) = common::load("ecdsa-p256-deterministic") else {
        return;
    };
    let cases = common::arr(&v, "composite_cases");
    assert!(!cases.is_empty());
    for case in cases {
        let name = common::s(case, "name");
        let sk = key_for(&v["keys"], common::s(case, "key"));
        let digest = common::s(case, "payload_canon_digest_hex");
        assert_eq!(
            hex::encode(composite_m_prime(
                common::s(case, "composite_alg_id"),
                digest
            )),
            common::s(case, "expected_m_prime_hex"),
            "{name}"
        );
        // Any ML-DSA seed will do: the component under test is the classical one.
        let wire = composite_sign_p256(digest, &sk, &[9u8; 32]).unwrap();
        let wire = serde_json::to_value(&wire).unwrap();
        assert_eq!(
            wire["signatures"][0], case["expected_ecdsa_component"],
            "{name}"
        );
    }
}

#[test]
fn m_prime_framing_matches() {
    let Some(v) = common::load("composite-m-prime") else {
        return;
    };
    let vectors = common::arr(&v, "vectors");
    assert!(!vectors.is_empty());
    for vector in vectors {
        let label = common::s(vector, "label");
        let m = composite_m_prime(
            common::s(vector, "composite_alg_id"),
            common::s(vector, "payload_canon_digest_hex"),
        );
        assert_eq!(
            hex::encode(&m),
            common::s(vector, "expected_m_prime_hex"),
            "{label}"
        );
        assert_eq!(
            m.len().to_string(),
            vector["expected_m_prime_len"].to_string().trim_matches('"'),
            "{label}"
        );
        assert_eq!(
            digest_hex_bytes(&m),
            common::s(vector, "expected_m_prime_sha3_256"),
            "{label}"
        );
    }
}
