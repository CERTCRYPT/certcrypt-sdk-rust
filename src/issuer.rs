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

//! The issuer: everything an emission needs except the network.
//!
//! [`Issuer`] holds the keys derived from the seed and the Level-1 binding, and
//! does every step that decides what an emission is: it builds the activation
//! request and adopts the answer, signs the per-request and per-read proofs,
//! mints and signs a certificate over the issuer's material with its capacity
//! evidence, checks a submission set before it is sent, and turns the node's
//! answer into one handle per certificate. It performs no I/O of its own beyond
//! the stores the deployment gives it, so it runs the same over any transport.
//!
//! **Server-side only.** The seed is the issuer's identity: anyone holding it
//! can issue as you.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use capacity_verify::holder_keyset::HolderKeySet;
use chrono::{SubsecRound, Utc};
use serde_json::{json, Value};

use crate::auth::{activation_message, issuer_auth_message, read_message, RequestUrlError};
use crate::base_certificate::{
    assemble_base_certificate, compute_expires_at, generate_nonce_hex, resolve_collection_subjects,
    CertificateError, PayloadParams, SubjectInput, SubjectSource,
};
use crate::capacity_evidence::{
    assemble_evidence, assert_submission_set_within_bound, evidence_digest_hex, EvidenceError,
    EvidenceParams, SignedLevel1, StableIdentifiers,
};
use crate::emission::{EmissionHandle, PreparedCommitment};
use crate::keys::{
    default_issuer_key_id, holder_key_set_from_seed, sign_with_leaf, IssuerKey, KeyError,
    MasterSeed,
};
use crate::random::RandomnessError;
use crate::rfc3339::{to_rfc3339_seconds, Timestamp, TimestampError};
use crate::rules::{
    assert_rules_domain_implemented, commitment_ttl_seconds, RulesDomainError,
    IMPLEMENTED_SUBJECT_PROFILES,
};
use crate::stores::{BindingStore, BindingStoreEntry, LeafStore, StoreError};
use crate::strict_json::strict_json_parse_bytes;
use crate::subject::SUBJECT_COLLECTION;
use crate::wire::{
    state_name, ActivationRequest, ActivationResult, IssueResponse, LooseCommitment, Operative,
};

/// Default end of the authorization activation mints.
pub const FAR_FUTURE: &str = "2100-01-01T00:00:00Z";

/// The leaf that proves possession of the key set at activation, and signs the
/// per-request and per-read proofs. Activation is not a commitment, so it does
/// not draw from the leaf store.
const POSSESSION_LEAF_INDEX: usize = 0;

/// How commitments are signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IssuerMode {
    /// Every commitment is signed with leaf 0 of a one-leaf tree.
    #[default]
    Stable,
    /// Every commitment is signed with a leaf never used before, from a
    /// [`LeafStore`], so two commitments cannot be linked by their key.
    Unlinkable,
}

/// Why the issuer refused or failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IssuerError {
    /// The rules domain is not one this SDK implements.
    #[error(transparent)]
    RulesDomain(#[from] RulesDomainError),
    /// The configuration cannot produce valid artifacts.
    #[error("{0}")]
    Config(String),
    /// There is no Level-1 binding and no way to obtain one.
    #[error("{0}")]
    NotActivated(String),
    /// The input cannot produce a valid emission.
    #[error("{0}")]
    Invalid(String),
    /// The node's answer to a submission carries no usable result.
    #[error("{0}")]
    Submit(String),
    /// The leaf store failed. Nothing was signed.
    #[error("leaf store failed: {0}")]
    LeafStore(#[source] StoreError),
    /// Key derivation or signing failed.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// The certificate could not be assembled.
    #[error(transparent)]
    Certificate(#[from] CertificateError),
    /// The capacity evidence could not be assembled.
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    /// A timestamp is not second-precision UTC.
    #[error(transparent)]
    Timestamp(#[from] TimestampError),
    /// A request URL cannot be signed.
    #[error(transparent)]
    RequestUrl(#[from] RequestUrlError),
    /// The random source could not be read. Nothing was signed, no leaf was
    /// reserved and no request was sent.
    #[error("no fresh randomness")]
    Randomness(#[from] RandomnessError),
}

/// What one certificate is minted from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareRequest {
    /// The subjects, at least one.
    pub subjects: Vec<SubjectInput>,
    /// Declared effective units. When `None`, the subjects' sum: 1 per plain
    /// subject, the declared cardinality per collection. A value given is used
    /// as given.
    pub declared_effective_units: Option<String>,
    /// The capacity consumed, `"0"` by default. Leave it: an issuer cannot know
    /// what an issuance will consume, and the figure the proof binds is
    /// resolved by the service.
    pub consumed_quantity: String,
    /// When the certificate is issued. `None` is now, on a whole second.
    pub issued_at: Option<Timestamp>,
    /// When the commitment expires. `None` is `issued_at` plus the rules
    /// domain's TTL.
    pub expires_at: Option<String>,
}

impl PrepareRequest {
    /// A request over `subjects`, everything else by default.
    pub fn new(subjects: Vec<SubjectInput>) -> Self {
        Self {
            subjects,
            declared_effective_units: None,
            consumed_quantity: "0".into(),
            issued_at: None,
            expires_at: None,
        }
    }

    /// Declare the effective units.
    pub fn declared_effective_units(mut self, units: impl Into<String>) -> Self {
        self.declared_effective_units = Some(units.into());
        self
    }

    /// Set when the certificate is issued.
    pub fn issued_at(mut self, issued_at: impl Into<Timestamp>) -> Self {
        self.issued_at = Some(issued_at.into());
        self
    }

    /// Set when the commitment expires.
    pub fn expires_at(mut self, expires_at: impl Into<String>) -> Self {
        self.expires_at = Some(expires_at.into());
        self
    }
}

/// Builds an [`Issuer`]. Obtain one with [`Issuer::builder`].
pub struct IssuerBuilder {
    seed: MasterSeed,
    rules_version: String,
    system_id: String,
    system_root_fingerprint: String,
    pool_id: Option<String>,
    holder_id: Option<String>,
    integration_key: Option<String>,
    signed_level1: Option<SignedLevel1>,
    mode: IssuerMode,
    tree_size: Option<usize>,
    leaf_store: Option<Arc<dyn LeafStore>>,
    binding_store: Option<Arc<dyn BindingStore>>,
    issuer_key: Option<IssuerKey>,
    issuer_key_id: Option<String>,
    commitment_ttl_seconds: Option<u32>,
    valid_until: Option<String>,
}

impl fmt::Debug for IssuerBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuerBuilder")
            .field("rules_version", &self.rules_version)
            .field("system_id", &self.system_id)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl IssuerBuilder {
    /// The capacity pool. Learned at activation when not set.
    pub fn pool_id(mut self, pool_id: impl Into<String>) -> Self {
        self.pool_id = Some(pool_id.into());
        self
    }

    /// The holder. Learned at activation, which overrides it; set it only with
    /// a pre-obtained binding.
    pub fn holder_id(mut self, holder_id: impl Into<String>) -> Self {
        self.holder_id = Some(holder_id.into());
        self
    }

    /// The integration key. Keep it in configuration with the seed and supply
    /// it on every start: using it does not consume it.
    pub fn integration_key(mut self, integration_key: impl Into<String>) -> Self {
        self.integration_key = Some(integration_key.into());
        self
    }

    /// A Level-1 binding obtained earlier. Needs [`IssuerBuilder::holder_id`].
    pub fn signed_level1(mut self, signed_level1: SignedLevel1) -> Self {
        self.signed_level1 = Some(signed_level1);
        self
    }

    /// How commitments are signed. [`IssuerMode::Stable`] by default.
    pub fn mode(mut self, mode: IssuerMode) -> Self {
        self.mode = mode;
        self
    }

    /// The number of operation keys: 1 in stable mode and 4096 in unlinkable
    /// mode by default.
    pub fn tree_size(mut self, tree_size: usize) -> Self {
        self.tree_size = Some(tree_size);
        self
    }

    /// The leaf store. Required in unlinkable mode.
    pub fn leaf_store(mut self, leaf_store: Arc<dyn LeafStore>) -> Self {
        self.leaf_store = Some(leaf_store);
        self
    }

    /// A cache for the Level-1 binding.
    pub fn binding_store(mut self, binding_store: Arc<dyn BindingStore>) -> Self {
        self.binding_store = Some(binding_store);
        self
    }

    /// A certificate-signing key. Derived from the seed by default.
    pub fn issuer_key(mut self, issuer_key: IssuerKey) -> Self {
        self.issuer_key = Some(issuer_key);
        self
    }

    /// The label stamped into the certificate's signer block. Defaults to
    /// `"issuer:"` and the first 32 characters of the key-set root.
    pub fn issuer_key_id(mut self, issuer_key_id: impl Into<String>) -> Self {
        self.issuer_key_id = Some(issuer_key_id.into());
        self
    }

    /// The commitment TTL. Defaults to the rules domain's published TTL; a
    /// registered domain without one needs it.
    pub fn commitment_ttl_seconds(mut self, ttl: u32) -> Self {
        self.commitment_ttl_seconds = Some(ttl);
        self
    }

    /// End of the authorization activation mints. [`FAR_FUTURE`] by default.
    /// Its start is fixed by the service.
    pub fn valid_until(mut self, valid_until: impl Into<String>) -> Self {
        self.valid_until = Some(valid_until.into());
        self
    }

    /// Check the configuration and derive the keys.
    ///
    /// The rules domain is checked first, so a refusal lands before any key is
    /// derived.
    pub fn build(self) -> Result<Issuer, IssuerError> {
        assert_rules_domain_implemented(&self.rules_version)?;
        let tree_size = self.tree_size.unwrap_or(match self.mode {
            IssuerMode::Stable => 1,
            IssuerMode::Unlinkable => 4096,
        });
        if self.mode == IssuerMode::Unlinkable && tree_size < 2 {
            return Err(IssuerError::Config(
                "unlinkable mode needs a tree_size >= 2 (a distinct leaf per cert)".into(),
            ));
        }
        if self.commitment_ttl_seconds == Some(0) {
            return Err(IssuerError::Config(
                "commitment_ttl_seconds must be a positive whole number of seconds: the verifier \
                 requires expires_at == issued_at + ttl, and a TTL of zero yields a commitment \
                 that is already expired"
                    .into(),
            ));
        }
        // No default store: an in-memory one would restart at zero and reuse
        // every leaf it handed out, the one failure no verifier can detect.
        if self.mode == IssuerMode::Unlinkable && self.leaf_store.is_none() {
            return Err(IssuerError::Config(
                "unlinkable mode requires a leaf_store: each commitment must be signed with a \
                 leaf never used before, and that bookkeeping has to survive restarts"
                    .into(),
            ));
        }

        let key_set = holder_key_set_from_seed(&self.seed, tree_size)?;
        let issuer_key = match self.issuer_key {
            Some(key) => key,
            None => IssuerKey::derive(
                &self.seed,
                self.issuer_key_id
                    .unwrap_or_else(|| default_issuer_key_id(key_set.root())),
            )?,
        };

        Ok(Issuer {
            rules_version: self.rules_version,
            system_id: self.system_id,
            system_root_fingerprint: self.system_root_fingerprint,
            mode: self.mode,
            key_set,
            issuer_key,
            commitment_ttl_seconds: self.commitment_ttl_seconds,
            leaf_store: self.leaf_store,
            binding_store: self.binding_store,
            integration_key: self.integration_key,
            valid_until: self.valid_until,
            binding: RwLock::new(BindingState {
                signed_level1: self.signed_level1,
                holder_id: self.holder_id,
                pool_id: self.pool_id,
            }),
            upstream_ids: Mutex::new(UpstreamIds::default()),
        })
    }
}

#[derive(Debug, Clone, Default)]
struct BindingState {
    signed_level1: Option<SignedLevel1>,
    holder_id: Option<String>,
    pool_id: Option<String>,
}

/// The issuer-side core. See the [module documentation](self).
///
/// Every method takes `&self`, and the type is `Send + Sync`: one instance can
/// serve concurrent emissions.
pub struct Issuer {
    rules_version: String,
    system_id: String,
    system_root_fingerprint: String,
    mode: IssuerMode,
    key_set: HolderKeySet,
    issuer_key: IssuerKey,
    commitment_ttl_seconds: Option<u32>,
    leaf_store: Option<Arc<dyn LeafStore>>,
    binding_store: Option<Arc<dyn BindingStore>>,
    integration_key: Option<String>,
    valid_until: Option<String>,
    binding: RwLock<BindingState>,
    /// Node-local operation id → the service's id for it, learned at submit or
    /// from a later read. Read proofs sign the id the service routes on.
    /// Bounded: see [`MAX_TRACKED_UPSTREAM_IDS`].
    upstream_ids: Mutex<UpstreamIds>,
}

/// Most operations whose upstream id one [`Issuer`] keeps in memory at once.
///
/// An entry is dropped when `Certcrypt::resolve_emission` reaches a final
/// result for its handle; past this bound the least recently registered one
/// goes first. A dropped entry costs nothing a handle cannot restore:
/// resolving a handle registers its `upstream_operation_id` again before it
/// reads.
pub(crate) const MAX_TRACKED_UPSTREAM_IDS: usize = 100_000;

/// Node-local operation id → the service's id for it, bounded by
/// [`MAX_TRACKED_UPSTREAM_IDS`]. Registering an id again makes it the most
/// recent.
#[derive(Default)]
struct UpstreamIds {
    /// operation id → (upstream id, registration number).
    ids: HashMap<String, (String, u64)>,
    /// registration number → operation id, oldest first.
    order: BTreeMap<u64, String>,
    next: u64,
}

impl UpstreamIds {
    fn get(&self, operation_id: &str) -> Option<&String> {
        self.ids.get(operation_id).map(|(upstream, _)| upstream)
    }

    /// Remember (or refresh) the upstream id of an operation.
    fn set(&mut self, operation_id: &str, upstream: &str) {
        self.forget(operation_id);
        let number = self.next;
        self.next += 1;
        self.ids
            .insert(operation_id.to_owned(), (upstream.to_owned(), number));
        self.order.insert(number, operation_id.to_owned());
        while self.ids.len() > MAX_TRACKED_UPSTREAM_IDS {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.ids.remove(&oldest);
        }
    }

    /// Remember the upstream id of an operation unless one is already known.
    fn learn(&mut self, operation_id: &str, upstream: &str) {
        if !self.ids.contains_key(operation_id) {
            self.set(operation_id, upstream);
        }
    }

    fn forget(&mut self, operation_id: &str) {
        if let Some((_, number)) = self.ids.remove(operation_id) {
            self.order.remove(&number);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.ids.len()
    }
}

impl fmt::Debug for Issuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issuer")
            .field("rules_version", &self.rules_version)
            .field("system_id", &self.system_id)
            .field("mode", &self.mode)
            .field("keyset_root", &self.key_set.root())
            .finish_non_exhaustive()
    }
}

impl Issuer {
    /// Start building an issuer from its seed and the three values its
    /// onboarding gives it.
    pub fn builder(
        keyset_seed: MasterSeed,
        rules_version: impl Into<String>,
        system_id: impl Into<String>,
        system_root_fingerprint: impl Into<String>,
    ) -> IssuerBuilder {
        IssuerBuilder {
            seed: keyset_seed,
            rules_version: rules_version.into(),
            system_id: system_id.into(),
            system_root_fingerprint: system_root_fingerprint.into(),
            pool_id: None,
            holder_id: None,
            integration_key: None,
            signed_level1: None,
            mode: IssuerMode::Stable,
            tree_size: None,
            leaf_store: None,
            binding_store: None,
            issuer_key: None,
            issuer_key_id: None,
            commitment_ttl_seconds: None,
            valid_until: None,
        }
    }

    /// The root of the issuer's operation-key tree.
    pub fn keyset_root(&self) -> &str {
        self.key_set.root()
    }

    /// The operation-key tree.
    pub fn key_set(&self) -> &HolderKeySet {
        &self.key_set
    }

    /// The certificate-signing key.
    pub fn issuer_key(&self) -> &IssuerKey {
        &self.issuer_key
    }

    /// How commitments are signed.
    pub fn mode(&self) -> IssuerMode {
        self.mode
    }

    /// The rules domain.
    pub fn rules_version(&self) -> &str {
        &self.rules_version
    }

    /// The system the issuer emits under.
    pub fn system_id(&self) -> &str {
        &self.system_id
    }

    fn state(&self) -> BindingState {
        self.binding
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// The Level-1 binding held in memory, if any. Public, no secret.
    pub fn binding(&self) -> Option<SignedLevel1> {
        self.state().signed_level1
    }

    /// The holder emission is attributed to, once known.
    pub fn holder_id(&self) -> Option<String> {
        self.state().holder_id
    }

    /// The capacity pool, once known.
    pub fn pool_id(&self) -> Option<String> {
        self.state().pool_id
    }

    /// The binding held in memory or, failing that, in the binding store.
    ///
    /// A store entry is adopted with the two identifiers bound to it. A store
    /// that fails to load counts as empty: the caller then activates.
    pub fn restore_binding(&self) -> Option<SignedLevel1> {
        if let Some(binding) = self.binding() {
            return Some(binding);
        }
        let entry = self.binding_store.as_ref()?.load().ok().flatten()?;
        let mut state = self
            .binding
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.signed_level1 = Some(entry.binding.clone());
        state.holder_id = Some(entry.holder_id);
        if state.pool_id.is_none() {
            state.pool_id = Some(entry.pool_id);
        }
        Some(entry.binding)
    }

    /// The body of `POST /v1/activate` for this issuer.
    ///
    /// Activation travels through a node, so the root is signed with a leaf of
    /// that very key set: only the holder of the seed can tie the integration
    /// key to this root.
    pub fn activation_request(&self) -> Result<ActivationRequest, IssuerError> {
        let Some(code) = self.integration_key.clone() else {
            return Err(IssuerError::NotActivated(
                "not activated: provide integration_key. Keep it in configuration alongside the \
                 keyset seed and supply it on every start; it is not consumed by use. A \
                 pre-obtained signed_level1 also works, but then holder_id must be set."
                    .into(),
            ));
        };
        let root = self.key_set.root().to_owned();
        let possession = sign_with_leaf(
            &self.key_set,
            POSSESSION_LEAF_INDEX,
            activation_message(&code, &root).as_bytes(),
        )?;
        Ok(ActivationRequest {
            code,
            holder_key_set_root: root,
            key_set_disclosure: self.disclosure()?,
            key_set_possession_b64: B64.encode(possession),
            rules_version: self.rules_version.clone(),
            system_root_fingerprint: self.system_root_fingerprint.clone(),
            valid_until: self
                .valid_until
                .clone()
                .unwrap_or_else(|| FAR_FUTURE.into()),
        })
    }

    /// Adopt a successful activation and return its binding.
    ///
    /// The holder is always the one activation bound, overriding any configured
    /// value; the pool only when none was configured. The binding store is
    /// updated on a best-effort basis: a failing store is not an error.
    pub fn adopt_activation(&self, result: ActivationResult) -> SignedLevel1 {
        {
            let mut state = self
                .binding
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.signed_level1 = Some(result.signed_level1.clone());
            state.holder_id = Some(result.holder_id.clone());
            if state.pool_id.is_none() {
                state.pool_id = Some(result.pool_id.clone());
            }
        }
        if let Some(store) = &self.binding_store {
            let _ = store.save(&BindingStoreEntry {
                binding: result.signed_level1.clone(),
                holder_id: result.holder_id,
                pool_id: result.pool_id,
            });
        }
        result.signed_level1
    }

    fn disclosure(
        &self,
    ) -> Result<capacity_artifacts::capacity_evidence::OperationKeyDisclosure, IssuerError> {
        self.key_set
            .disclosure(POSSESSION_LEAF_INDEX)
            .ok_or_else(|| IssuerError::Config("the key set has no leaf 0".into()))
    }

    /// A possession proof over `message`, as the base64 JSON object the node
    /// reads: the binding, the leaf's disclosure, the challenge and the leaf's
    /// signature over `message`.
    fn possession_proof(
        &self,
        signed_level1: &SignedLevel1,
        challenge: &str,
        message: &str,
    ) -> Result<String, IssuerError> {
        let possession = sign_with_leaf(&self.key_set, POSSESSION_LEAF_INDEX, message.as_bytes())?;
        let proof = json!({
            "signed_level1": signed_level1,
            "disclosure": self.disclosure()?,
            "challenge": challenge,
            "possession_b64": B64.encode(possession),
        });
        Ok(B64.encode(proof.to_string()))
    }

    /// The `x-certcrypt-issuer-auth` header value for one request, or `None`
    /// before activation.
    ///
    /// The challenge is fresh per call and the signature covers it with the
    /// request ([`issuer_auth_message`]): the node accepts it once, and a copy
    /// is good only for repeating that very request. Mint one per attempt.
    pub fn issuer_auth_proof(
        &self,
        method: &str,
        url: &str,
        body: &[u8],
    ) -> Result<Option<String>, IssuerError> {
        let Some(signed_level1) = self.binding() else {
            return Ok(None);
        };
        let challenge = fresh_challenge()?;
        let message = issuer_auth_message(&challenge, method, url, body)?;
        self.possession_proof(&signed_level1, &challenge, &message)
            .map(Some)
    }

    /// The issuer's half of a read over `resource`, or `None` before
    /// activation.
    ///
    /// A read carries no artifact the issuer signed, so the service derives its
    /// scope from who signed the resource, not from the node that relays it.
    /// A node-local operation id is replaced by the service's id when the
    /// issuer knows it, because that is the id the service routes on. The
    /// challenge is accepted once, so the relaying node cannot read again on
    /// its own.
    pub fn read_proof(&self, resource: &str) -> Result<Option<String>, IssuerError> {
        let Some(signed_level1) = self.binding() else {
            return Ok(None);
        };
        let resource = self.upstream_id_for(resource);
        let challenge = fresh_challenge()?;
        self.possession_proof(
            &signed_level1,
            &challenge,
            &read_message(&challenge, &resource),
        )
        .map(Some)
    }

    /// The id a read over `operation_id` signs: the service's id when known.
    pub fn upstream_id_for(&self, operation_id: &str) -> String {
        self.upstream_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(operation_id)
            .cloned()
            .unwrap_or_else(|| operation_id.to_owned())
    }

    /// Record the service's id for an operation the node delivered late. An id
    /// already known is kept.
    pub fn learn_upstream_id(&self, operation_id: &str, upstream_operation_id: &str) {
        self.upstream_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .learn(operation_id, upstream_operation_id);
    }

    /// Drop the service's id kept for an operation that needs no further read.
    pub(crate) fn forget_upstream_id(&self, operation_id: &str) {
        self.upstream_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .forget(operation_id);
    }

    /// Register the service's id a stored handle carries, before reading it.
    pub fn register_handle(&self, handle: &EmissionHandle) {
        if let Some(upstream) = &handle.upstream_operation_id {
            self.upstream_ids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .set(&handle.operation_id, upstream);
        }
    }

    /// Sign one certificate and its capacity evidence without sending them.
    ///
    /// Everything irreversible happens here: the certificate is signed and the
    /// leaf and operation salt are spent. Needs the binding in memory (see
    /// [`Issuer::restore_binding`] and [`Issuer::adopt_activation`]).
    ///
    /// The checks run in a fixed order: binding, pool, holder, system root,
    /// system id, subjects, subject profiles, TTL.
    pub fn prepare(&self, request: PrepareRequest) -> Result<PreparedCommitment, IssuerError> {
        let state = self.state();
        let Some(signed_level1) = state.signed_level1 else {
            return Err(IssuerError::NotActivated(
                "not activated: activate before preparing, or supply a signed_level1 with its \
                 holder_id"
                    .into(),
            ));
        };
        let Some(pool_id) = state.pool_id else {
            return Err(IssuerError::Invalid(
                "no pool_id (set pool_id or obtain it from activation)".into(),
            ));
        };
        let Some(holder_id) = state.holder_id else {
            return Err(IssuerError::Invalid(
                "no holder_id: it is learned from activation; provide an integration_key, or set \
                 holder_id when supplying signed_level1"
                    .into(),
            ));
        };
        if self.system_root_fingerprint.is_empty() {
            return Err(IssuerError::Config(
                "prepare requires system_root_fingerprint (the root_id)".into(),
            ));
        }
        if self.system_id.is_empty() {
            return Err(IssuerError::Config(
                "prepare requires system_id (e.g. \"certcrypt\"). Without it the certificate \
                 carries an empty payload.system_id and every conformant verifier rejects it"
                    .into(),
            ));
        }
        if request.subjects.is_empty() {
            return Err(IssuerError::Invalid(
                "prepare requires a non-empty subjects list".into(),
            ));
        }
        // A profile this SDK does not implement is refused rather than
        // approximated (rules-domain/1 §14.2).
        for (index, subject) in request.subjects.iter().enumerate() {
            if !IMPLEMENTED_SUBJECT_PROFILES.contains(&subject.profile.as_str()) {
                return Err(IssuerError::Invalid(format!(
                    "subject[{index}] declares profile \"{}\", which this SDK does not \
                     implement. It implements: {}. The profile fixes how the subject is \
                     canonicalized and committed to, so emitting under one this SDK cannot \
                     canonicalize would bind the certificate to a commitment no conforming \
                     verifier reproduces.",
                    subject.profile,
                    sorted_profiles()
                )));
            }
        }

        let ttl = self
            .commitment_ttl_seconds
            .or_else(|| commitment_ttl_seconds(&self.rules_version));
        if request.expires_at.is_none() && ttl.is_none() {
            return Err(IssuerError::Config(format!(
                "no commitment TTL for rules_version \"{}\". The TTL is a public rule of the \
                 rules domain and the verifier requires expires_at == issued_at + ttl, so it \
                 cannot be guessed. Set commitment_ttl_seconds, or use a rules_version with a \
                 published TTL",
                self.rules_version
            )));
        }
        // A value given is used as given: an empty string fails as the
        // malformed timestamp it is.
        let issued_at = match &request.issued_at {
            Some(t) => t.to_rfc3339_seconds()?,
            None => to_rfc3339_seconds(&Utc::now().trunc_subsecs(0))?,
        };
        let expires_at = match request.expires_at {
            Some(e) => e,
            None => compute_expires_at(&issued_at, ttl.unwrap_or_default())?,
        };
        crate::to_rfc3339_seconds_str(&expires_at)?;

        // Every random input exists before a leaf is reserved, so an
        // unreadable random source costs no leaf.
        let mut operation_salt = [0u8; 32];
        crate::random::fill(&mut operation_salt)?;
        let authorization_id = derive_authorization_id(&signed_level1);

        let mut params = MintParams::new(
            &request.subjects,
            &self.issuer_key,
            &self.key_set,
            &signed_level1,
            StableIdentifiers {
                holder_id,
                pool_id,
                authorization_id,
            },
            &self.system_id,
            &self.rules_version,
            issued_at,
            expires_at,
            0,
            &operation_salt,
        )?;
        // Spent here, at signing: in unlinkable mode this leaf never comes back,
        // even when signing then fails.
        params.leaf_index = self.next_leaf()?;
        params.system_root_fingerprint = Some(self.system_root_fingerprint.clone());
        params.consumed_quantity = request.consumed_quantity;
        if let Some(units) = request.declared_effective_units {
            params.declared_effective_units = units;
        }
        mint_verifiable_certificate(params)
    }

    fn next_leaf(&self) -> Result<u64, IssuerError> {
        let store = match self.mode {
            IssuerMode::Stable => return Ok(0),
            IssuerMode::Unlinkable => self.leaf_store.as_ref().ok_or_else(|| {
                IssuerError::Config("unlinkable mode requires a leaf_store".into())
            })?,
        };
        let leaf = store.next_leaf().map_err(IssuerError::LeafStore)?;
        match usize::try_from(leaf) {
            Ok(index) if index < self.key_set.len() => Ok(leaf),
            _ => Err(IssuerError::Config(format!(
                "the leaf store returned leaf {leaf}, but the key set has {} leaves: every leaf \
                 is spent. Rotate to a larger tree_size; a leaf is never reused",
                self.key_set.len()
            ))),
        }
    }

    /// Check a submission set before it is sent: one to
    /// [`MAX_SUBMISSION_SET_MEMBERS`](crate::MAX_SUBMISSION_SET_MEMBERS)
    /// members, all under one authorization.
    pub fn check_submission(prepared: &[PreparedCommitment]) -> Result<(), IssuerError> {
        let Some(first) = prepared.first() else {
            return Err(IssuerError::Invalid(
                "submit requires a non-empty list of prepared commitments".into(),
            ));
        };
        assert_submission_set_within_bound(prepared.len())?;
        for (index, item) in prepared.iter().enumerate() {
            if item.authorization_id != first.authorization_id {
                return Err(IssuerError::Invalid(format!(
                    "prepared[{index}] carries authorization_id \"{}\" but prepared[0] carries \
                     \"{}\". One submission set is one issuer under one authorization; the node \
                     refuses a mixed set. Submit them as separate requests.",
                    item.authorization_id, first.authorization_id
                )));
            }
        }
        Ok(())
    }

    /// One handle per prepared commitment, in input order, from the node's
    /// answer to their submission.
    ///
    /// Each member is matched by its `commitment_index`, falling back to its
    /// position. A whole-request failure, which comes back with no results and
    /// the reason in the top-level `state`, is reported with that reason.
    pub fn handles_from_response(
        &self,
        prepared: &[PreparedCommitment],
        response: &IssueResponse,
    ) -> Result<Vec<EmissionHandle>, IssuerError> {
        response
            .check_indices(prepared.len())
            .map_err(|e| IssuerError::Submit(e.into()))?;
        let mut handles = Vec::with_capacity(prepared.len());
        for (position, item) in prepared.iter().enumerate() {
            let member = response
                .results
                .iter()
                .find(|r| r.commitment_index == position as u64);
            let operation_id = member.map(|m| m.operation_id.as_str()).unwrap_or("");
            if operation_id.is_empty() {
                return Err(match &response.state {
                    Some(whole) if !state_name(whole).is_empty() => {
                        let detail = whole
                            .get("error")
                            .and_then(Value::as_str)
                            .map(|d| format!(" — {d}"))
                            .unwrap_or_default();
                        IssuerError::Submit(format!("submit failed: {}{detail}", state_name(whole)))
                    }
                    _ => IssuerError::Submit(format!(
                        "submit: node returned no operation_id for prepared[{position}] \
                         (results had {} entries and no top-level state)",
                        response.results.len()
                    )),
                });
            }
            let upstream = member
                .and_then(|m| m.upstream_operation_id())
                .map(str::to_owned);
            if let Some(upstream) = &upstream {
                self.upstream_ids
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .set(operation_id, upstream);
            }
            handles.push(EmissionHandle {
                operation_id: operation_id.to_owned(),
                upstream_operation_id: upstream,
                independence_ref: evidence_digest_hex(&item.commitment.capacity_evidence),
                commitment_index: member.map_or(position as u64, |m| m.commitment_index),
                capacity_evidence: item.commitment.capacity_evidence.clone(),
                base_certificate: item.base_certificate.clone(),
                collections: item.collections.clone(),
            });
        }
        Ok(handles)
    }
}

/// `<milliseconds since the epoch>.<base64 of 16 random bytes>`, fresh per call.
fn fresh_challenge() -> Result<String, RandomnessError> {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let mut nonce = [0u8; 16];
    crate::random::fill(&mut nonce)?;
    Ok(format!("{ms}.{}", B64.encode(nonce)))
}

fn sorted_profiles() -> String {
    let mut profiles = IMPLEMENTED_SUBJECT_PROFILES.to_vec();
    profiles.sort_unstable();
    profiles.join(", ")
}

/// `"auth:"` and the first 32 characters of the binding's key-set root.
pub fn derive_authorization_id(signed_level1: &SignedLevel1) -> String {
    let root = &signed_level1.level1_binding.holder_key_set_root;
    format!("auth:{}", &root[..32.min(root.len())])
}

/// The subjects' effective units: 1 per plain subject, the declared cardinality
/// per collection (its leaf count when given by leaves). A malformed collection
/// counts 1; the node derives the figure again and refuses a mismatch, so the
/// declaration cannot understate what the certificate carries.
pub fn sum_effective_units(subjects: &[SubjectInput]) -> String {
    let total: u64 = subjects
        .iter()
        .map(|s| {
            if s.profile != SUBJECT_COLLECTION {
                return 1;
            }
            match &s.source {
                SubjectSource::Leaves(leaves) => (leaves.len() as u64).max(1),
                SubjectSource::Material(material) => declared_cardinality(material).unwrap_or(1),
            }
        })
        .sum();
    total.to_string()
}

fn declared_cardinality(material: &[u8]) -> Option<u64> {
    let value = strict_json_parse_bytes(material).ok()?;
    let n = match value.get("declared_cardinality")? {
        Value::String(s) => s.parse::<i64>().ok()?,
        Value::Number(n) => n.as_i64()?,
        _ => return None,
    };
    u64::try_from(n).ok().filter(|n| *n > 0)
}

/// Explicit signing inputs. The caller allocates the operation leaf and fresh salt.
#[non_exhaustive]
pub struct MintParams<'a> {
    /// Subjects in certificate order.
    pub subjects: &'a [SubjectInput],
    /// Fresh hexadecimal certificate nonce, also used to resolve collections.
    pub nonce_hex: String,
    /// Key that signs the base certificate.
    pub issuer_key: &'a IssuerKey,
    /// System identifier in the certificate payload.
    pub system_id: String,
    /// Rules domain version for the certificate.
    pub rules_version: String,
    /// Root identifier for the system domain, when supplied.
    pub system_root_fingerprint: Option<String>,
    /// Private capacity holder identifier.
    pub holder_id: String,
    /// Private capacity pool identifier.
    pub pool_id: String,
    /// Private identifier of the authorization.
    pub authorization_id: String,
    /// Signed Level-1 authorization included in the evidence.
    pub signed_level1: &'a SignedLevel1,
    /// Quantity committed to consumption, in decimal notation.
    pub consumed_quantity: String,
    /// Declared effective units for all subjects, in decimal notation.
    pub declared_effective_units: String,
    /// Issuance instant in RFC 3339 format at second precision.
    pub issued_at: String,
    /// Commitment expiry instant in RFC 3339 format at second precision.
    pub expires_at: String,
    /// Holder keys bound to the Level-1 authorization.
    pub key_set: &'a HolderKeySet,
    /// Allocated signing leaf. Never reuse a leaf in unlinkable mode.
    pub leaf_index: u64,
    /// Fresh operation salt. Never reuse it across operations.
    pub operation_salt: &'a [u8],
}
impl<'a> MintParams<'a> {
    /// Set explicit signing inputs with a fresh nonce, zero consumed quantity
    /// and effective units calculated from the subjects. Set the system root
    /// fingerprint and any overrides before signing. This does not reserve a leaf.
    ///
    /// # Errors
    ///
    /// [`RandomnessError`] when the random source cannot be read for the nonce.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        subjects: &'a [SubjectInput],
        issuer_key: &'a IssuerKey,
        key_set: &'a HolderKeySet,
        signed_level1: &'a SignedLevel1,
        stable: StableIdentifiers,
        system_id: impl Into<String>,
        rules_version: impl Into<String>,
        issued_at: impl Into<String>,
        expires_at: impl Into<String>,
        leaf_index: u64,
        operation_salt: &'a [u8],
    ) -> Result<Self, RandomnessError> {
        Ok(Self {
            subjects,
            issuer_key,
            key_set,
            signed_level1,
            holder_id: stable.holder_id,
            pool_id: stable.pool_id,
            authorization_id: stable.authorization_id,
            system_id: system_id.into(),
            rules_version: rules_version.into(),
            issued_at: issued_at.into(),
            expires_at: expires_at.into(),
            leaf_index,
            operation_salt,
            system_root_fingerprint: None,
            nonce_hex: generate_nonce_hex()?,
            consumed_quantity: "0".into(),
            declared_effective_units: sum_effective_units(subjects),
        })
    }
}

/// Sign locally with explicit inputs. Use Issuer::prepare for automatic leaf allocation.
pub fn mint_verifiable_certificate(
    params: MintParams<'_>,
) -> Result<PreparedCommitment, IssuerError> {
    let MintParams {
        subjects,
        nonce_hex,
        issuer_key,
        system_id,
        rules_version,
        system_root_fingerprint,
        holder_id,
        pool_id,
        authorization_id,
        signed_level1,
        consumed_quantity,
        declared_effective_units,
        issued_at,
        expires_at,
        key_set,
        leaf_index,
        operation_salt,
    } = params;
    crate::to_rfc3339_seconds_str(&issued_at)?;
    crate::to_rfc3339_seconds_str(&expires_at)?;
    if pool_id.is_empty() {
        return Err(IssuerError::Invalid("missing pool_id".into()));
    }
    let index = usize::try_from(leaf_index)
        .ok()
        .filter(|&i| i < key_set.len())
        .ok_or_else(|| {
            IssuerError::Invalid(format!(
                "leaf_index {leaf_index} out of range for the key set"
            ))
        })?;
    let (resolved, collections) = resolve_collection_subjects(subjects, &nonce_hex)?;
    let minted = assemble_base_certificate(
        issuer_key,
        &resolved,
        &PayloadParams {
            nonce_hex,
            issued_at: Timestamp::Text(issued_at.clone()),
            system_id,
            rules_version,
            root_id: system_root_fingerprint,
            context: None,
        },
    )?;

    let stable = StableIdentifiers {
        holder_id: holder_id.clone(),
        pool_id: pool_id.clone(),
        authorization_id: authorization_id.clone(),
    };
    let evidence = assemble_evidence(&EvidenceParams {
        signed_level1,
        certificate_commitment_digest: minted.certificate_commitment_digest,
        consumed_quantity,
        declared_effective_units,
        issued_at,
        expires_at,
        stable: &stable,
        key_set,
        leaf_index: index,
        operation_salt,
    })?;

    Ok(PreparedCommitment {
        commitment: LooseCommitment {
            capacity_evidence: evidence,
            operative: Operative { holder_id, pool_id },
        },
        base_certificate: minted.base_certificate,
        authorization_id,
        leaf_index,
        collections,
    })
}

#[cfg(test)]
mod upstream_ids_tests {
    use super::{UpstreamIds, MAX_TRACKED_UPSTREAM_IDS};

    #[test]
    fn the_upstream_ids_one_instance_keeps_are_bounded_oldest_first_out() {
        let mut ids = UpstreamIds::default();
        for i in 0..MAX_TRACKED_UPSTREAM_IDS {
            ids.set(&format!("op-{i}"), &format!("up-{i}"));
        }
        ids.set("op-0", "up-0"); // registered again: now the most recent
        ids.set("op-new", "up-new");
        assert_eq!(ids.len(), MAX_TRACKED_UPSTREAM_IDS);
        assert_eq!(ids.get("op-1"), None, "the oldest registration went");
        assert_eq!(ids.get("op-0").map(String::as_str), Some("up-0"));
        assert_eq!(ids.get("op-new").map(String::as_str), Some("up-new"));
        assert_eq!(ids.order.len(), ids.ids.len());
    }

    #[test]
    fn learning_keeps_a_known_id_and_forgetting_drops_it() {
        let mut ids = UpstreamIds::default();
        ids.learn("op-1", "up-1");
        ids.learn("op-1", "up-other");
        assert_eq!(ids.get("op-1").map(String::as_str), Some("up-1"));
        ids.forget("op-1");
        assert_eq!(ids.get("op-1"), None);
        assert!(ids.order.is_empty());
    }
}
