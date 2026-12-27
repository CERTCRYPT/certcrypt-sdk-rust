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

//! The issuer's keys, all derived from one 32-byte master seed.
//!
//! The issuer keeps only the seed secret. From it the SDK reconstructs, on every
//! run and on any machine:
//!
//! - the **operation-key tree** (`holder-keyset.merkle-sha3-256/1`): leaf `i` is
//!   the ML-DSA-65 key with seed `SHA3-256(master_seed || "op-key/<i>")`, and the
//!   tree's root is what the Level-1 authorization commits to;
//! - the **certificate-signing key**, a P-256 + ML-DSA-65 composite under two
//!   labels of its own (conformance family `issuer-key-derivation`):
//!   - P-256: `material = SHA3-256(seed || "issuer-cert-key/p256")`,
//!     `scalar = (int_be(material) mod (n - 1)) + 1`;
//!   - ML-DSA-65: `KeyGen_internal(SHA3-256(seed || "issuer-cert-key/mldsa"))`.
//!
//! The labels differ from each other and from `op-key/<i>`, so the certificate
//! key is independent of every operation key. The key id is a label carried in
//! the certificate's signer block; it never enters the derivation.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use capacity_verify::holder_keyset::{HolderKeySet, OperationKey};
use capacity_verify::{ecdsa_p256, mldsa};
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::bigint::{Encoding, NonZero, U256};

use crate::digest::digest_bytes;

/// The key material is malformed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
    /// The master seed is not 32 bytes.
    #[error("master seed must be 32 bytes (64 hex characters)")]
    SeedLength,
    /// The master seed is not hex.
    #[error("master seed is not hex")]
    SeedHex,
    /// A key set has at least one key.
    #[error("holder key set size must be a positive integer")]
    EmptyKeySet,
    /// The signing library refused the material.
    #[error("key material: {0}")]
    Material(String),
    /// The random source could not be read for a fresh seed.
    #[error("no fresh randomness")]
    Randomness(#[from] crate::RandomnessError),
}

/// A 32-byte master seed. Its `Debug` output never shows the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct MasterSeed([u8; 32]);

impl MasterSeed {
    /// From raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        bytes.try_into().map(Self).map_err(|_| KeyError::SeedLength)
    }

    /// From 64 hex characters.
    pub fn from_hex(hex_seed: &str) -> Result<Self, KeyError> {
        let bytes = hex::decode(hex_seed).map_err(|_| KeyError::SeedHex)?;
        Self::from_bytes(&bytes)
    }

    /// The seed bytes. Handle them as the secret they are.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    fn labelled(&self, label: &[u8]) -> [u8; 32] {
        let mut pre = Vec::with_capacity(32 + label.len());
        pre.extend_from_slice(&self.0);
        pre.extend_from_slice(label);
        digest_bytes(&pre)
    }
}

impl std::fmt::Debug for MasterSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterSeed(<redacted>)")
    }
}

/// The P-256 group order n, big-endian.
const P256_N: U256 =
    U256::from_be_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");

/// Fold 32 seed-derived bytes into a P-256 scalar in `[1, n)`:
/// `(int_be(material) mod (n - 1)) + 1`, as 32 big-endian bytes.
pub fn scalar_from_seed_material(material: &[u8; 32]) -> [u8; 32] {
    let n_minus_1 = NonZero::new(P256_N.wrapping_sub(&U256::ONE)).expect("n - 1 is non-zero");
    let v = U256::from_be_slice(material).rem(&n_minus_1);
    v.wrapping_add(&U256::ONE).to_be_bytes()
}

/// The issuer's composite certificate-signing key.
#[derive(Clone)]
pub struct IssuerKey {
    /// The label carried in the certificate's signer block.
    pub id: String,
    p256: SigningKey,
    mldsa_seed: Vec<u8>,
    /// P-256 public key, SEC1 uncompressed, standard base64.
    pub pub_p256_b64: String,
    /// ML-DSA-65 public key, standard base64.
    pub pub_mldsa_b64: String,
}

impl std::fmt::Debug for IssuerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuerKey")
            .field("id", &self.id)
            .field("pub_p256_b64", &self.pub_p256_b64)
            .field("pub_mldsa_b64", &self.pub_mldsa_b64)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl IssuerKey {
    /// Derive the certificate-signing key from the master seed. `id` is a label
    /// only: the same seed yields the same key under any id.
    pub fn derive(seed: &MasterSeed, id: impl Into<String>) -> Result<Self, KeyError> {
        let scalar = scalar_from_seed_material(&seed.labelled(b"issuer-cert-key/p256"));
        let p256 = SigningKey::from_bytes(&scalar.into())
            .map_err(|e| KeyError::Material(e.to_string()))?;
        let xi = seed.labelled(b"issuer-cert-key/mldsa");
        Self::from_components(id, p256, &xi)
    }

    /// Import a P-256 signing key and a 32-byte ML-DSA-65 seed.
    /// Both public keys are derived from the supplied private components.
    /// Build the key with [`P256SigningKey`](crate::P256SigningKey), for
    /// example `P256SigningKey::from_slice(&scalar)`; no direct `p256`
    /// dependency is needed.
    pub fn from_components(
        id: impl Into<String>,
        p256: crate::P256SigningKey,
        seed: &[u8],
    ) -> Result<Self, KeyError> {
        let (mldsa_pub, mldsa_seed) =
            mldsa::keypair_from_seed(seed).map_err(|e| KeyError::Material(e.to_string()))?;
        Ok(Self {
            id: id.into(),
            pub_p256_b64: B64.encode(ecdsa_p256::public_key_sec1(&p256, false)),
            pub_mldsa_b64: B64.encode(&mldsa_pub),
            p256,
            mldsa_seed,
        })
    }

    /// The P-256 signing half.
    pub fn p256(&self) -> &crate::P256SigningKey {
        &self.p256
    }

    /// The ML-DSA-65 signing half, as the seed the protocol crates sign with.
    pub fn mldsa_secret(&self) -> &[u8] {
        &self.mldsa_seed
    }
}

/// The operation-key tree derived from the master seed.
pub fn holder_key_set_from_seed(seed: &MasterSeed, size: usize) -> Result<HolderKeySet, KeyError> {
    if size == 0 {
        return Err(KeyError::EmptyKeySet);
    }
    let keys = (0..size)
        .map(|i| {
            let (public_key, secret_key) =
                mldsa::keypair_from_seed(&seed.labelled(format!("op-key/{i}").as_bytes()))
                    .map_err(|e| KeyError::Material(e.to_string()))?;
            Ok(OperationKey {
                public_key,
                secret_key,
            })
        })
        .collect::<Result<Vec<_>, KeyError>>()?;
    HolderKeySet::from_keys(keys).map_err(|_| KeyError::EmptyKeySet)
}

/// The issuer key id used when none is configured: `"issuer:"` followed by the
/// first 32 characters of the issuer's own `holder_key_set_root`.
pub fn default_issuer_key_id(holder_key_set_root: &str) -> String {
    format!(
        "issuer:{}",
        &holder_key_set_root[..32.min(holder_key_set_root.len())]
    )
}

/// `derive_issuer_key(master_seed, id)`: the certificate-signing key from the
/// master seed. Same as [`IssuerKey::derive`].
pub fn derive_issuer_key(seed: &MasterSeed, id: impl Into<String>) -> Result<IssuerKey, KeyError> {
    IssuerKey::derive(seed, id)
}

/// A fresh issuer key from the operating system's CSPRNG, for development and
/// tests. An issuer derives its key from its seed with [`derive_issuer_key`].
pub fn generate_issuer_key(id: impl Into<String>) -> Result<IssuerKey, KeyError> {
    let mut seed = [0u8; 32];
    crate::random::fill(&mut seed)?;
    IssuerKey::derive(&MasterSeed(seed), id)
}

/// The \`holder_key_set_root\` of the tree a seed derives, without keeping the
/// keys: the value an issuer supplies to obtain its Level-1 authorization.
pub fn holder_key_set_root_from_seed(seed: &MasterSeed, size: usize) -> Result<String, KeyError> {
    Ok(holder_key_set_from_seed(seed, size)?.root().to_owned())
}

/// Sign \`msg\` with the operation key at \`leaf_index\`. The caller never reuses a
/// leaf: two commitments signed by one leaf are linkable.
pub fn sign_with_leaf(
    set: &HolderKeySet,
    leaf_index: usize,
    msg: &[u8],
) -> Result<Vec<u8>, KeyError> {
    let key = set.key(leaf_index).ok_or_else(|| {
        KeyError::Material(format!(
            "leaf_index {leaf_index} out of range (tree_size {})",
            set.len()
        ))
    })?;
    mldsa::sign_detached(&key.secret_key, msg).map_err(|e| KeyError::Material(e.to_string()))
}
