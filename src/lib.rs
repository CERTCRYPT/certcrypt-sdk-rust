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

//! CERTCRYPT issuer-side SDK.
//!
//! Builds the artifacts an issuer emits: canonical subject bytes and their
//! commitments, base certificates and capacity evidence. Selected artifacts can
//! reach `Independent` through `Proof of Independence`, after which later
//! verification no longer depends on the issuer's live systems.
//!
//! The SDK checks form, not meaning: it never decides whether certified content
//! is true, and it never sees the issuer's original material beyond the bytes it
//! is asked to commit to.

pub mod ai_decision;
pub mod auth;
pub mod base_certificate;
pub mod capacity_evidence;
pub mod client;
pub mod collection_merkle;
pub mod commitment_inclusion;
pub mod digest;
pub mod emission;
pub mod issuance;
pub mod issuer;
pub mod jcs;
pub mod keys;
pub mod random;
#[cfg(test)]
mod random_tests;
pub mod retry;
pub mod rfc3339;
pub mod rules;
pub mod stores;
pub mod strict_json;
pub mod subject;
pub mod subject_preconditions;
pub mod wire;

// The same names the JavaScript and Python SDKs export, at the crate root.
pub use ai_decision::{
    build_ai_decision_part, build_ai_decision_subject, AiDecisionInput, AiDecisionMaterialInput,
    AiModel, BuiltAiDecisionPart, BuiltAiDecisionSubject, ObservationScope,
};
pub use base_certificate::{
    assemble_base_certificate, assemble_context_snapshot_certificate, assemble_unsigned_payload,
    compute_anchor_commitment, compute_expires_at, generate_nonce_hex, issuer_key_fingerprint_hex,
    payload_canon_digest_hex, resolve_collection_subjects, ConsistencyContext, MintedCertificate,
    PayloadParams, ResolvedCollection, SubjectInput,
};
pub use capacity_artifacts::capacity_evidence::OperationKeyDisclosure;
pub use capacity_artifacts::capacity_evidence::{
    CapacityEvidence, ProjectedAuthorization, ProjectedCommitment, ZERO_DATA_PROFILE,
};
pub use capacity_artifacts::composite_sig::{
    ComponentSignature, CompositeSignatureWire, PROFILE_P256_MLDSA65,
};
pub use capacity_artifacts::Level1AuthorizationBinding;
pub use capacity_evidence::{
    assemble_evidence, assert_submission_set_within_bound, evidence_digest_hex,
    projected_commitment_signing_bytes, SignedLevel1, StableIdentifiers,
    MAX_SUBMISSION_SET_MEMBERS,
};
pub use capacity_verify::composite::{composite_m_prime, composite_sign_p256};
pub use capacity_verify::holder_keyset::{HolderKeySet, OperationKey};
pub use capacity_verify::P256SigningKey;
pub use collection_merkle::{
    build_collection, collection_inclusion_proof, collection_leaf_hash, collection_merkle_root,
    collection_node_hash, BuiltCollection, CollectionLeafInput, COLLECTION_MERKLE_SCHEME,
};
pub use commitment_inclusion::{
    build_commitment_inclusion_proof, commitment_leaf_hash, commitment_subtree_root,
    CommitmentInclusionProof, COMMITMENT_LEAF_VERSION,
};
pub use digest::{digest_bytes, digest_hex_bytes, digest_hex_text};
pub use jcs::{jcs_canonicalize_bytes, jcs_canonicalize_string};
pub use keys::{derive_issuer_key, generate_issuer_key, IssuerKey, MasterSeed};
pub use rfc3339::{to_rfc3339_seconds, to_rfc3339_seconds_str, Timestamp};
pub use subject::{
    canonical_bytes_for_subject, compute_subject_commitment, subject_local_digest_hex,
    SUBJECT_AI_DECISION, SUBJECT_BINARY, SUBJECT_COLLECTION, SUBJECT_CONTEXT_SNAPSHOT,
    SUBJECT_EMAIL, SUBJECT_TEXT, SUPPORTED_SUBJECT_PROFILES,
};
pub use subject_preconditions::SubjectPreconditionError;

pub use auth::{activation_message, issuer_auth_message, read_message};
pub use client::{
    assemble_verification_package, NodeClient, NodeClientBuilder, NodeError, RequestSigner,
    SignerError, VerificationContext, WaitOptions, WaitProgress, WaitStrategy,
};
pub use emission::{
    export_emission_handle, import_emission_handle, EmissionHandle, HandleError,
    PartialFragmentError, PreparedCommitment, RecoveryFragment, SubmitResult,
};
pub use issuance::{
    Certcrypt, CertcryptError, EmissionResolution, IssueResult, ResolveOptions, SubmitOptions,
    UnconfirmedSubmission,
};
pub use issuer::{
    mint_verifiable_certificate, Issuer, IssuerBuilder, IssuerError, IssuerMode, MintParams,
    PrepareRequest, FAR_FUTURE,
};
pub use random::RandomnessError;
pub use retry::{RetryPolicy, RETRY_DEFAULTS};
pub use rules::{
    commitment_ttl_seconds, implemented_rules_versions, register_rules_domain, RulesDomainError,
    IMPLEMENTED_SUBJECT_PROFILES, SUPPORTED_RULES_VERSIONS,
};
pub use stores::{BindingStore, BindingStoreEntry, InMemoryLeafStore, LeafStore, StoreError};
pub use wire::{
    parse_activation_response, ActivationRequest, ActivationResponseError, ActivationResult,
    ActivationStatus, DeadLetter, EmissionRecord, FallbackPolicy, IssueResponse, LooseCommitment,
    MemberResult, OperationRecord, OperationState, Operative, SettlementPreferences,
    SettlementProgress, SettlementWindowEstimate, UnresolvedEmission, UnresolvedEmissions,
};
