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

//! The `base_certificate` with a verifiable subject anchor, issuer side.
//!
//! The issuer builds and SIGNS the certificate with its own key. CERTCRYPT never
//! holds that key and never signs on the issuer's behalf.
//!
//! One rule causes most cross-language failures:
//!
//! ```text
//! commitment_digest_hex = SHA3-256(ASCII(nonce_hex) || ASCII(subject_local_digest_hex))
//! ```
//!
//! The two hex strings are concatenated as ASCII text and never decoded to bytes
//! first. Decoding them gives a commitment no other implementation reproduces,
//! and nothing about it looks wrong.

use std::sync::LazyLock;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use capacity_artifacts::canonical::{canonicalize, is_lower_hex_64};
use capacity_verify::composite::composite_sign_p256;
use regex_lite::Regex;
use serde_json::{json, Map, Value};

use crate::collection_merkle::{build_collection, CollectionError, CollectionLeafInput};
use crate::digest::{digest_hex_bytes, digest_hex_text};
use crate::keys::IssuerKey;
use crate::random::RandomnessError;
use crate::rfc3339::{add_seconds, Timestamp, TimestampError};
use crate::subject::{
    compute_subject_commitment, subject_local_digest_hex, SubjectError, SUBJECT_CONTEXT_SNAPSHOT,
};

/// The certificate's `schema` value.
pub const CERTIFICATE_SCHEMA: &str = "certcrypt-certificate";

/// Why a certificate could not be assembled. Each is caught here because a
/// verifier would reject it later, and a local failure is cheaper than one a
/// third party discovers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CertificateError {
    /// An input is malformed.
    #[error("{0}")]
    Invalid(String),
    /// A subject has no canonical bytes.
    #[error("subject {index}: {source}")]
    Subject {
        /// The subject's position.
        index: usize,
        /// Why it failed.
        source: SubjectError,
    },
    /// A collection subject could not be built.
    #[error("subject {index}: {source}")]
    Collection {
        /// The subject's position.
        index: usize,
        /// Why it failed.
        source: CollectionError,
    },
    /// A timestamp is not second-precision UTC.
    #[error(transparent)]
    Timestamp(#[from] TimestampError),
    /// Canonicalization or signing failed.
    #[error("{0}")]
    Crypto(String),
    /// The random source could not be read for a nonce.
    #[error("no fresh randomness")]
    Randomness(#[from] RandomnessError),
}

fn invalid(msg: impl Into<String>) -> CertificateError {
    CertificateError::Invalid(msg.into())
}

/// Where a subject's bytes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjectSource {
    /// The original bytes. For JSON-object profiles, the JSON source: the VALUE
    /// is what gets canonicalized.
    Material(Vec<u8>),
    /// A `subject.collection/1` declared by its ordered leaves. The SDK builds the
    /// descriptor at issuance, because its salt is this certificate's own nonce.
    Leaves(Vec<CollectionLeafInput>),
}

/// One subject to certify: its declared profile and where its bytes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectInput {
    /// The subject profile, e.g. `subject.text/1`.
    pub profile: String,
    /// The subject's bytes or leaves.
    pub source: SubjectSource,
}

impl SubjectInput {
    /// A subject given by its bytes.
    pub fn material(profile: impl Into<String>, material: impl Into<Vec<u8>>) -> Self {
        Self {
            profile: profile.into(),
            source: SubjectSource::Material(material.into()),
        }
    }

    /// A collection given by its leaves.
    pub fn leaves(leaves: Vec<CollectionLeafInput>) -> Self {
        Self {
            profile: crate::subject::SUBJECT_COLLECTION.into(),
            source: SubjectSource::Leaves(leaves),
        }
    }
}

/// A collection built during issuance: the descriptor signed inside the
/// certificate, which carries the leaf hashes, and those leaf hashes in order.
/// The descriptor never carries the elements themselves: proving that an
/// element belongs to the collection still requires holding that element.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ResolvedCollection {
    /// The subject's position in the certificate.
    pub subject_index: usize,
    /// The four-member descriptor.
    pub descriptor: Value,
    /// Leaf hashes in leaf order.
    pub leaf_hashes: Vec<String>,
}

/// A subject ready for the payload: canonical-ready bytes and, for a
/// collection, the descriptor that rides inside the signed subject entry.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedSubject {
    /// The subject profile.
    pub profile: String,
    /// The bytes whose canonical form is committed.
    pub material: Vec<u8>,
    /// The collection descriptor, for a collection subject.
    pub collection: Option<Value>,
}

/// A signed certificate and `certificate_commitment_digest = SHA3-256(JCS(certificate))`.
#[derive(Debug, Clone, PartialEq)]
pub struct MintedCertificate {
    /// The certificate, as JSON.
    pub base_certificate: Value,
    /// SHA3-256 of its RFC 8785 form.
    pub certificate_commitment_digest: String,
}

/// The optional CCVP/1 declared context (CCVP/1 §5.2), signed with the payload.
/// Declaring it lets a verifier evaluate consistency; it never changes
/// `Issued` or `Independent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyContext {
    /// The snapshot issuer's id.
    pub snapshot_issuer_id: String,
    /// The composite fingerprint of the key that signs the snapshots.
    pub snapshot_issuer_fingerprint_digest_hex: String,
    /// The context set the certificate names.
    pub context_set_id: String,
}

impl ConsistencyContext {
    fn to_json(&self) -> Result<Value, CertificateError> {
        if !is_lower_hex_64(&self.snapshot_issuer_fingerprint_digest_hex) {
            return Err(invalid(
                "context.snapshot_issuer_fingerprint_digest_hex must be 64 lowercase hex chars (CCVP/1 §5.2)",
            ));
        }
        if self.context_set_id.is_empty() {
            return Err(invalid(
                "context.context_set_id must be a non-empty string (CCVP/1 §5.2)",
            ));
        }
        Ok(json!({
            "snapshot_issuer_id": self.snapshot_issuer_id,
            "snapshot_issuer_fingerprint_digest_hex": self.snapshot_issuer_fingerprint_digest_hex,
            "context_set_id": self.context_set_id,
        }))
    }
}

/// Everything a payload needs besides its subjects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadParams {
    /// 64 lowercase hex characters, never reused across certificates.
    pub nonce_hex: String,
    /// When the certificate is issued, on a whole second.
    pub issued_at: Timestamp,
    /// The system the certificate is issued under.
    pub system_id: String,
    /// The rules domain, e.g. `rules/2026-01`.
    pub rules_version: String,
    /// The optional root id, 64 lowercase hex characters.
    pub root_id: Option<String>,
    /// The optional CCVP/1 declared context.
    pub context: Option<ConsistencyContext>,
}

/// Turn every `Leaves` subject into a concrete collection descriptor.
pub fn resolve_collection_subjects(
    subjects: &[SubjectInput],
    nonce_hex: &str,
) -> Result<(Vec<ResolvedSubject>, Vec<ResolvedCollection>), CertificateError> {
    let salt = nonce_hex.as_bytes();
    let mut resolved = Vec::with_capacity(subjects.len());
    let mut collections = Vec::new();
    for (index, s) in subjects.iter().enumerate() {
        match &s.source {
            SubjectSource::Material(m) => resolved.push(ResolvedSubject {
                profile: s.profile.clone(),
                material: m.clone(),
                collection: None,
            }),
            SubjectSource::Leaves(leaves) => {
                let built = build_collection(salt, leaves)
                    .map_err(|source| CertificateError::Collection { index, source })?;
                // The descriptor is both what the commitment digests and what the
                // verifier reads: the same bytes serve twice.
                let material = canonicalize(&built.descriptor)
                    .map_err(|e| CertificateError::Crypto(e.to_string()))?;
                resolved.push(ResolvedSubject {
                    profile: s.profile.clone(),
                    material,
                    collection: Some(built.descriptor.clone()),
                });
                collections.push(ResolvedCollection {
                    subject_index: index,
                    descriptor: built.descriptor,
                    leaf_hashes: built.leaf_hashes,
                });
            }
        }
    }
    Ok((resolved, collections))
}

/// `SHA3-256(ASCII(nonce_hex) || ASCII(SHA3-256(RFC8785(anchor))))`.
pub fn compute_anchor_commitment(anchor: &Value) -> Result<String, CertificateError> {
    let nonce = anchor["nonce_hex"]
        .as_str()
        .ok_or_else(|| invalid("anchor.nonce_hex is missing"))?;
    let canon = canonicalize(anchor).map_err(|e| CertificateError::Crypto(e.to_string()))?;
    Ok(digest_hex_text(&format!(
        "{nonce}{}",
        digest_hex_bytes(&canon)
    )))
}

/// A 256-bit nonce from the operating system's CSPRNG, as 64 lowercase hex.
///
/// The nonce salts every commitment in the certificate: reusing one across
/// certificates would make their subject commitments comparable.
///
/// # Errors
///
/// [`RandomnessError`] when the random source cannot be read. No nonce is
/// substituted: a certificate needs a fresh one or none at all.
pub fn generate_nonce_hex() -> Result<String, RandomnessError> {
    let mut bytes = [0u8; 32];
    crate::random::fill(&mut bytes)?;
    Ok(hex::encode(bytes))
}

/// `issued_at + ttl_seconds`. The TTL comes from the active rules domain; it is
/// never chosen here.
pub fn compute_expires_at(issued_at: &str, ttl_seconds: u32) -> Result<String, CertificateError> {
    if ttl_seconds == 0 {
        return Err(invalid(
            "ttl_seconds must be a positive whole number of seconds",
        ));
    }
    Ok(add_seconds(issued_at, i64::from(ttl_seconds))?)
}

/// The unsigned payload with its subject anchor. Subject order is preserved and
/// significant.
pub fn assemble_unsigned_payload(
    subjects: &[ResolvedSubject],
    params: &PayloadParams,
) -> Result<Value, CertificateError> {
    if !is_lower_hex_64(&params.nonce_hex) {
        return Err(invalid(format!(
            "nonce_hex must be 64 lowercase hex chars (got {:?})",
            params.nonce_hex
        )));
    }
    if subjects.is_empty() {
        return Err(invalid("at least one subject is required"));
    }
    if let Some(root_id) = &params.root_id {
        if !is_lower_hex_64(root_id) {
            return Err(invalid(format!(
                "root_id must be 64 lowercase hex chars when present (got {root_id:?})"
            )));
        }
    }
    let issued_at = params.issued_at.to_rfc3339_seconds()?;
    let context = params
        .context
        .as_ref()
        .map(ConsistencyContext::to_json)
        .transpose()?;

    let entries = subjects
        .iter()
        .enumerate()
        .map(|(index, s)| {
            let local = subject_local_digest_hex(&s.profile, &s.material)
                .map_err(|source| CertificateError::Subject { index, source })?;
            let mut entry = Map::new();
            entry.insert("profile".into(), json!(s.profile));
            entry.insert(
                "commitment_digest_hex".into(),
                json!(compute_subject_commitment(&params.nonce_hex, &local)),
            );
            // The descriptor rides INSIDE the subject so each leaf's profile is
            // signed: the profile decides how a leaf canonicalizes.
            if let Some(c) = &s.collection {
                entry.insert("collection".into(), c.clone());
            }
            Ok(Value::Object(entry))
        })
        .collect::<Result<Vec<_>, CertificateError>>()?;

    let mut anchor = Map::new();
    anchor.insert("issued_at".into(), json!(issued_at));
    anchor.insert("nonce_hex".into(), json!(params.nonce_hex));
    if let Some(root_id) = &params.root_id {
        anchor.insert("root_id".into(), json!(root_id));
    }
    anchor.insert("subjects".into(), Value::Array(entries));
    let anchor = Value::Object(anchor);

    let mut payload = Map::new();
    payload.insert(
        "anchor_commitment_digest_hex".into(),
        json!(compute_anchor_commitment(&anchor)?),
    );
    payload.insert("anchor".into(), anchor);
    payload.insert("system_id".into(), json!(params.system_id));
    payload.insert("rules_version".into(), json!(params.rules_version));
    if let Some(ctx) = context {
        payload.insert("context".into(), ctx);
    }
    Ok(Value::Object(payload))
}

/// `payload_canon_digest_hex = SHA3-256(RFC8785(payload))`.
pub fn payload_canon_digest_hex(payload: &Value) -> Result<String, CertificateError> {
    canonicalize(payload)
        .map(|b| digest_hex_bytes(&b))
        .map_err(|e| CertificateError::Crypto(e.to_string()))
}

/// Sign a payload under the composite profile and wrap it as a certificate.
pub fn sign_payload(
    payload: Value,
    issuer_key: &IssuerKey,
) -> Result<MintedCertificate, CertificateError> {
    let canon_digest = payload_canon_digest_hex(&payload)?;
    let composite =
        composite_sign_p256(&canon_digest, issuer_key.p256(), issuer_key.mldsa_secret())
            .map_err(|e| CertificateError::Crypto(e.to_string()))?;
    let composite =
        serde_json::to_value(&composite).map_err(|e| CertificateError::Crypto(e.to_string()))?;
    let base_certificate = json!({
        "schema": CERTIFICATE_SCHEMA,
        "payload": payload,
        "payload_canon_digest_hex": canon_digest,
        "signatures": [{
            "role": "issuer",
            "sig_target": "payload_canon_digest_hex",
            "alg": composite["alg"],
            "mode": composite["mode"],
            "signatures": composite["signatures"],
            "signer": {
                "id": issuer_key.id,
                "pub_p256_b64": issuer_key.pub_p256_b64,
                "pub_mldsa_b64": issuer_key.pub_mldsa_b64,
            },
        }],
    });
    let certificate_commitment_digest = payload_canon_digest_hex(&base_certificate)?;
    Ok(MintedCertificate {
        base_certificate,
        certificate_commitment_digest,
    })
}

/// Mint a signed base certificate. The issuer signs, client-side.
pub fn assemble_base_certificate(
    issuer_key: &IssuerKey,
    subjects: &[ResolvedSubject],
    params: &PayloadParams,
) -> Result<MintedCertificate, CertificateError> {
    sign_payload(assemble_unsigned_payload(subjects, params)?, issuer_key)
}

/// The composite fingerprint of an issuer key (CCVP/1 §8.1):
/// `SHA3-256(pub_p256_bytes || pub_mldsa_bytes)`, classical first.
pub fn issuer_key_fingerprint_hex(
    pub_p256_b64: &str,
    pub_mldsa_b64: &str,
) -> Result<String, CertificateError> {
    let mut bytes = B64
        .decode(pub_p256_b64)
        .map_err(|e| invalid(e.to_string()))?;
    bytes.extend(
        B64.decode(pub_mldsa_b64)
            .map_err(|e| invalid(e.to_string()))?,
    );
    Ok(digest_hex_bytes(&bytes))
}

/// CCSP/1 §7.3.1 timestamps, which CCVP/1 §6.3 adopts.
static CCVP_TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$").unwrap()
});

fn assert_snapshot_shape(snapshot: &Value) -> Result<(), CertificateError> {
    let fail = |what: String| invalid(format!("context snapshot: {what} (CCVP/1 §6, §7.1)"));
    let ts = |v: &Value| v.as_str().is_some_and(|s| CCVP_TIMESTAMP.is_match(s));
    let non_empty = |v: &Value| v.as_str().is_some_and(|s| !s.is_empty());
    let obj = snapshot
        .as_object()
        .ok_or_else(|| fail("the snapshot must be a JSON object".into()))?;
    for k in ["context_set_id", "snapshot_id"] {
        if !obj.get(k).is_some_and(non_empty) {
            return Err(fail(format!("{k} must be a non-empty string")));
        }
    }
    if !obj.get("issued_at").is_some_and(ts) {
        return Err(fail(
            "issued_at must be an RFC 3339 UTC timestamp ending in Z".into(),
        ));
    }
    let entries = obj
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| fail("entries must be an array".into()))?;
    for (i, e) in entries.iter().enumerate() {
        let e = e
            .as_object()
            .ok_or_else(|| fail(format!("entries[{i}] must be an object")))?;
        if !e.get("issuer_id").is_some_and(non_empty) {
            return Err(fail(format!(
                "entries[{i}].issuer_id must be a non-empty string"
            )));
        }
        if !e
            .get("pub_fingerprint_digest_hex")
            .and_then(Value::as_str)
            .is_some_and(is_lower_hex_64)
        {
            return Err(fail(format!(
                "entries[{i}].pub_fingerprint_digest_hex must be 64 lowercase hex chars"
            )));
        }
        if !e.get("status").is_some_and(Value::is_string) {
            return Err(fail(format!("entries[{i}].status must be a string")));
        }
        if !e.get("valid_from").is_some_and(ts) {
            return Err(fail(format!(
                "entries[{i}].valid_from must be an RFC 3339 UTC timestamp"
            )));
        }
        for k in ["valid_to", "revoked_at"] {
            if let Some(v) = e.get(k) {
                if !v.is_null() && !ts(v) {
                    return Err(fail(format!(
                        "entries[{i}].{k} must be null or an RFC 3339 UTC timestamp"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Mint a CCVP/1 context snapshot certificate: a base certificate carrying
/// `snapshot` as `payload.snapshot` and exactly one `subject.context-snapshot/1`
/// subject committing to it (CCVP/1 §5.1). The snapshot is carried exactly as
/// given, so fix array order and timestamp spelling before calling. Verifiers
/// take the snapshot issuer from the signature, never from the snapshot.
pub fn assemble_context_snapshot_certificate(
    snapshot: &Value,
    issuer_key: &IssuerKey,
    params: &PayloadParams,
) -> Result<MintedCertificate, CertificateError> {
    if params.context.is_some() {
        return Err(invalid(
            "a context snapshot certificate declares no consistency context of its own",
        ));
    }
    assert_snapshot_shape(snapshot)?;
    let material =
        serde_json::to_vec(snapshot).map_err(|e| CertificateError::Crypto(e.to_string()))?;
    let subject = ResolvedSubject {
        profile: SUBJECT_CONTEXT_SNAPSHOT.into(),
        material,
        collection: None,
    };
    let mut payload = assemble_unsigned_payload(std::slice::from_ref(&subject), params)?;
    payload["snapshot"] = snapshot.clone();
    sign_payload(payload, issuer_key)
}
