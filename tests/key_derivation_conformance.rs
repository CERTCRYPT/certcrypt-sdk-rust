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

//! The issuer's keys from its seed, against `key-derivation` and
//! `issuer-key-derivation`.
//!
//! A divergence here is not a wrong digest downstream: it is a different
//! IDENTITY. Certificates still verify, each carrying its own public keys, while
//! one seed signs under two identities, and nothing later notices.

mod common;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use capacity_verify::composite::composite_root_fingerprint;
use capacity_verify::{ecdsa_p256, mldsa};
use certcrypt::digest::digest_bytes;
use certcrypt::keys::*;

#[test]
fn one_seed_materializes_the_system_composite_identity() {
    let Some(v) = common::load("key-derivation") else {
        return;
    };
    assert!(common::s(&v["rules"], "p256").contains("certcrypt/composite/p256/v1"));
    assert_eq!(ecdsa_p256::P256_DERIVE_INFO, b"certcrypt/composite/p256/v1");
    for vector in common::arr(&v, "vectors") {
        let label = common::s(vector, "label");
        let seed: [u8; 32] = hex::decode(common::s(vector, "seed_hex"))
            .unwrap()
            .try_into()
            .unwrap();
        let sk = ecdsa_p256::signing_key_from_seed(&seed);
        let uncompressed = ecdsa_p256::public_key_sec1(&sk, false);
        assert_eq!(
            hex::encode(&uncompressed),
            common::s(vector, "p256_public_key_sec1_uncompressed_hex"),
            "{label}"
        );
        assert_eq!(
            hex::encode(ecdsa_p256::public_key_sec1(&sk, true)),
            common::s(vector, "p256_public_key_sec1_compressed_hex"),
            "{label}"
        );
        // The seed IS the FIPS 204 input, used verbatim.
        let (pqc, _) = mldsa::keypair_from_seed(&seed).unwrap();
        assert_eq!(
            B64.encode(&pqc),
            common::s(vector, "mldsa65_public_key_b64"),
            "{label}"
        );
        // Classical FIRST, uncompressed.
        assert_eq!(
            composite_root_fingerprint(&uncompressed, &pqc),
            common::s(vector, "composite_root_fingerprint"),
            "{label}"
        );
    }
}

#[test]
fn the_issuer_seed_derives_the_contract_keys() {
    let Some(v) = common::load("issuer-key-derivation") else {
        return;
    };
    assert_eq!(common::s(&v, "profile"), "issuer-key-derivation/1");
    let vectors = common::arr(&v, "vectors");
    assert!(!vectors.is_empty());
    for vector in vectors {
        let name = common::s(vector, "name");
        let seed = MasterSeed::from_hex(common::s(vector, "master_seed_hex")).unwrap();

        // The intermediate values, so a divergence names its step.
        let mut pre = seed.expose().to_vec();
        pre.extend_from_slice(b"issuer-cert-key/p256");
        let material = digest_bytes(&pre);
        assert_eq!(
            hex::encode(material),
            common::s(vector, "expected_p256_material_hex"),
            "{name}"
        );
        assert_eq!(
            hex::encode(scalar_from_seed_material(&material)),
            common::s(vector, "expected_p256_scalar_hex"),
            "{name}"
        );
        let mut pre = seed.expose().to_vec();
        pre.extend_from_slice(b"issuer-cert-key/mldsa");
        assert_eq!(
            hex::encode(digest_bytes(&pre)),
            common::s(vector, "expected_mldsa_xi_hex"),
            "{name}"
        );

        let key = IssuerKey::derive(&seed, "any-label").unwrap();
        assert_eq!(
            key.pub_p256_b64,
            common::s(vector, "expected_pub_p256_b64"),
            "{name}"
        );
        assert_eq!(
            key.pub_mldsa_b64,
            common::s(vector, "expected_pub_mldsa_b64"),
            "{name}"
        );

        let size = vector["tree_size"].as_u64().unwrap() as usize;
        let set = holder_key_set_from_seed(&seed, size).unwrap();
        assert_eq!(
            set.root(),
            common::s(vector, "expected_holder_key_set_root"),
            "{name}"
        );
        assert_eq!(
            default_issuer_key_id(set.root()),
            common::s(vector, "expected_default_key_id"),
            "{name}"
        );
    }
}

#[test]
fn the_key_id_is_a_label_that_never_changes_the_key() {
    let Some(v) = common::load("issuer-key-derivation") else {
        return;
    };
    let cases = common::arr(&v, "key_id_cases");
    assert!(!cases.is_empty());
    for case in cases {
        let seed = MasterSeed::from_hex(common::s(case, "master_seed_hex")).unwrap();
        let key = IssuerKey::derive(&seed, common::s(case, "issuer_key_id")).unwrap();
        assert_eq!(key.id, common::s(case, "issuer_key_id"));
        assert_eq!(key.pub_p256_b64, common::s(case, "expected_pub_p256_b64"));
        assert_eq!(key.pub_mldsa_b64, common::s(case, "expected_pub_mldsa_b64"));
    }
}

#[test]
fn seeds_are_validated_and_never_printed() {
    assert_eq!(
        MasterSeed::from_bytes(&[0u8; 31]),
        Err(KeyError::SeedLength)
    );
    assert_eq!(MasterSeed::from_hex("zz"), Err(KeyError::SeedHex));
    let seed = MasterSeed::from_bytes(&[7u8; 32]).unwrap();
    assert!(!format!("{seed:?}").contains("07"));
    let key = IssuerKey::derive(&seed, "k").unwrap();
    assert!(format!("{key:?}").contains("<redacted>"));
    assert_eq!(
        holder_key_set_from_seed(&seed, 0).unwrap_err(),
        KeyError::EmptyKeySet
    );
}
