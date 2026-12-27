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

//! The one issuance surface: [`Certcrypt`].
//!
//! The issuer supplies the material and its subject profile; this does the rest.
//! It activates the integration, mints a signed certificate whose commitment is
//! derived from the material, submits it through the node, and resolves it to a
//! verification package once it has settled:
//!
//! ```no_run
//! # async fn run(certcrypt: certcrypt::Certcrypt) -> Result<(), certcrypt::CertcryptError> {
//! use certcrypt::{PrepareRequest, SubjectInput};
//! let issued = certcrypt
//!     .issue(PrepareRequest::new(vec![SubjectInput::material(
//!         "subject.text/1",
//!         b"Invoice 2026-0042\n".to_vec(),
//!     )]), None)
//!     .await?;
//! // Persist `issued.handle`, then later:
//! let resolution = certcrypt.resolve_emission(&issued.handle, Default::default()).await?;
//! # Ok(()) }
//! ```
//!
//! There is no opaque-digest mode: an issuance always commits to real material,
//! so a third party can bind the proof to that exact content.

use std::sync::Arc;

use serde_json::Value;

use crate::base_certificate::ResolvedCollection;
use crate::capacity_evidence::SignedLevel1;
use crate::client::{
    assemble_verification_package, new_request_id, NodeClient, NodeError, RequestSigner,
    VerificationContext, WaitOptions, WaitStrategy,
};
use crate::emission::{EmissionHandle, PreparedCommitment, SubmitResult};
use crate::issuer::{Issuer, IssuerError, PrepareRequest};
use crate::wire::{
    IssueResponse, LooseCommitment, OperationState, SettlementPreferences,
    SettlementWindowEstimate, UnresolvedEmissions,
};

/// Why an issuance call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CertcryptError {
    /// The issuer refused or failed; nothing was sent.
    #[error(transparent)]
    Issuer(#[from] IssuerError),
    /// The node refused or could not be reached. From [`Certcrypt::submit`]
    /// and [`Certcrypt::issue`], only when the node cannot have accepted the
    /// submission: nothing was sent, or every attempt was refused outright.
    #[error(transparent)]
    Node(#[from] NodeError),
    /// A submission whose outcome is unknown: an attempt may have been
    /// accepted although the call failed. It carries what is needed to submit
    /// the same request again.
    #[error(transparent)]
    Unconfirmed(Box<UnconfirmedSubmission>),
}

/// A submission whose outcome is unknown ([`NodeError::outcome_unknown`]).
///
/// The node may have accepted an attempt although the call failed. To
/// reconcile, submit the same request again:
///
/// ```ignore
/// let result = certcrypt
///     .submit(unconfirmed.prepared(), unconfirmed.retry_options())
///     .await?;
/// ```
///
/// The node deduplicates on the `request_id`, so a submission it already
/// accepted is answered, not registered twice; the commitments are not signed
/// again and only the request's authentication is fresh. Do not prepare the
/// same material again: that signs a second commitment and, in unlinkable
/// mode, spends another leaf.
///
/// The commitments are a copy taken when the submission was made, in their
/// order. Its `Debug` output and its message name the request id only.
#[derive(Clone)]
#[non_exhaustive]
pub struct UnconfirmedSubmission {
    request_id: String,
    prepared: Vec<PreparedCommitment>,
    settlement_preferences: Option<SettlementPreferences>,
    error: NodeError,
}

impl UnconfirmedSubmission {
    /// The `request_id` every attempt carried.
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// The settlement preferences the attempts carried. Send them again
    /// unchanged: a request id names one submission, and the node either
    /// answers it as first submitted or refuses a request that differs.
    pub fn settlement_preferences(&self) -> Option<&SettlementPreferences> {
        self.settlement_preferences.as_ref()
    }

    /// The options that send the same request again: the same `request_id`
    /// and the same settlement preferences.
    pub fn retry_options(&self) -> SubmitOptions {
        SubmitOptions {
            settlement_preferences: self.settlement_preferences.clone(),
            request_id: Some(self.request_id.clone()),
        }
    }

    /// The prepared commitments the attempts carried, in submission order.
    pub fn prepared(&self) -> &[PreparedCommitment] {
        &self.prepared
    }

    /// The prepared commitments, to submit again.
    pub fn into_prepared(self) -> Vec<PreparedCommitment> {
        self.prepared
    }

    /// Why the last attempt failed.
    pub fn error(&self) -> &NodeError {
        &self.error
    }
}

impl std::fmt::Debug for UnconfirmedSubmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnconfirmedSubmission")
            .field("request_id", &self.request_id)
            .field("commitments", &self.prepared.len())
            .field("error", &self.error.to_string())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for UnconfirmedSubmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the outcome of submission {} is unknown: submit the same request again",
            self.request_id
        )
    }
}

impl std::error::Error for UnconfirmedSubmission {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl RequestSigner for Issuer {
    fn issuer_auth_proof(
        &self,
        method: &str,
        url: &str,
        body: &[u8],
    ) -> Result<Option<String>, crate::SignerError> {
        Issuer::issuer_auth_proof(self, method, url, body).map_err(Into::into)
    }

    fn read_proof(&self, resource: &str) -> Result<Option<String>, crate::SignerError> {
        Issuer::read_proof(self, resource).map_err(Into::into)
    }

    fn learn_upstream_id(&self, operation_id: &str, upstream_operation_id: &str) {
        Issuer::learn_upstream_id(self, operation_id, upstream_operation_id);
    }
}

/// What [`Certcrypt::issue`] returns.
#[derive(Debug, Clone, PartialEq)]
pub struct IssueResult {
    /// The node's response.
    pub response: IssueResponse,
    /// The signed commitment as sent.
    pub commitment: LooseCommitment,
    /// The authorization it was signed under.
    pub authorization_id: String,
    /// The handle that resolves the emission later. Persist it.
    pub handle: EmissionHandle,
    /// The collection subjects built for the certificate. The same values
    /// travel signed inside the base certificate; keep this or the certificate.
    pub collections: Vec<ResolvedCollection>,
}

/// Options of [`Certcrypt::submit`].
#[derive(Debug, Clone, Default)]
pub struct SubmitOptions {
    /// The elected settlement window. Operational only.
    pub settlement_preferences: Option<SettlementPreferences>,
    /// The idempotency key; a new one by default, and when empty.
    pub request_id: Option<String>,
}

/// Options of [`Certcrypt::resolve_emission`].
#[derive(Debug, Clone, Default)]
pub struct ResolveOptions {
    /// What the package records; this instance's rules domain and system by
    /// default.
    pub verification_context: Option<VerificationContext>,
    /// Wait inline. By default a resolution is one status check; it waits only
    /// when this asks for more than one attempt, sets `max_wait_ms` or selects
    /// [`WaitStrategy::Auto`].
    pub wait: Option<WaitOptions>,
}

/// The outcome of resolving an emission.
#[derive(Debug, Clone, PartialEq)]
pub enum EmissionResolution {
    /// Settled: the verification package is ready.
    Independent {
        /// The node's state.
        node_state: OperationState,
        /// The package an offline verifier consumes.
        verification_package: Value,
        /// The capacity-evidence digest.
        independence_ref: String,
    },
    /// Still being settled.
    Pending {
        /// The node's state.
        node_state: OperationState,
        /// The window the node expects to settle in; schedule the next call
        /// around it rather than polling blindly.
        settlement_window: Option<SettlementWindowEstimate>,
        /// The operator's estimate has passed: it is taking longer than
        /// estimated. Not a deadline; passing it changes nothing about the
        /// operation.
        past_estimate: bool,
    },
    /// Ended without a proof: rejected, insufficient capacity, a replay, or a
    /// submission that failed.
    Rejected {
        /// The node's state.
        node_state: OperationState,
    },
    /// The accepted operation can no longer reach Independent and consumed
    /// nothing (`submission-set/1` §11.1). The certificate stays Issued; a new
    /// emission under a fresh authorization is the way to Independent.
    Expired {
        /// The node's state.
        node_state: OperationState,
        /// `authorization_expired_before_finality` or
        /// `commitment_window_expired`.
        reason_code: String,
    },
}

/// The issuer-side entry point: an [`Issuer`] and the [`NodeClient`] it
/// speaks through.
///
/// **Server-side only.** The seed is the issuer's identity: anyone holding it
/// can issue as you.
#[derive(Debug)]
pub struct Certcrypt {
    issuer: Arc<Issuer>,
    client: NodeClient,
    activation: tokio::sync::Mutex<()>,
}

impl Certcrypt {
    /// Issue through the node at `node_base_url` with the default client.
    pub fn new(issuer: Issuer, node_base_url: impl Into<String>) -> Self {
        Self::with_client(issuer, NodeClient::new(node_base_url))
    }

    /// Issue through `client`. The issuer becomes its signer unless the client
    /// already has one.
    pub fn with_client(issuer: Issuer, client: NodeClient) -> Self {
        let issuer = Arc::new(issuer);
        client.bind_signer(issuer.clone());
        Self {
            issuer,
            client,
            activation: tokio::sync::Mutex::new(()),
        }
    }

    /// The issuer.
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// The node client.
    pub fn client(&self) -> &NodeClient {
        &self.client
    }

    /// Activate the integration without issuing anything, to confirm the
    /// credentials at deploy time.
    ///
    /// Idempotent, consumes no capacity, creates no certificate: once the key
    /// is bound to this seed's root, presenting it again is a replay answered
    /// with the same binding. A refusal carries the node's
    /// [`code`](NodeError::code): `integration_key_replaced` (configure the
    /// latest key) or `key_set_root_already_bound` (this seed belongs to
    /// another integration).
    pub async fn activate(&self) -> Result<SignedLevel1, CertcryptError> {
        self.ensure_activated().await
    }

    /// The Level-1 binding: held in memory, then from the binding store, then
    /// by activating with the integration key. The last step makes a cold
    /// restart work with nothing persisted.
    pub async fn ensure_activated(&self) -> Result<SignedLevel1, CertcryptError> {
        if let Some(binding) = self.issuer.restore_binding() {
            return Ok(binding);
        }
        // One activation at a time; whoever waited finds the binding adopted.
        let _guard = self.activation.lock().await;
        if let Some(binding) = self.issuer.restore_binding() {
            return Ok(binding);
        }
        let request = self.issuer.activation_request()?;
        let result = self.client.activate(&request).await?;
        Ok(self.issuer.adopt_activation(result))
    }

    /// Sign one certificate without sending it, so several can be submitted
    /// together. See [`Issuer::prepare`]: this is where the leaf is spent.
    pub async fn prepare(
        &self,
        request: PrepareRequest,
    ) -> Result<PreparedCommitment, CertcryptError> {
        self.ensure_activated().await?;
        Ok(self.issuer.prepare(request)?)
    }

    /// Submit prepared commitments as one submission set, and return one
    /// handle per commitment in input order.
    ///
    /// To retry a failed send, call this again with the same prepared
    /// commitments: they are not signed again, and only each attempt's
    /// authentication proof is fresh. When the node may have accepted an
    /// attempt, the error is [`CertcryptError::Unconfirmed`]: submit again with
    /// its [`retry_options`](UnconfirmedSubmission::retry_options).
    pub async fn submit(
        &self,
        prepared: &[PreparedCommitment],
        options: SubmitOptions,
    ) -> Result<SubmitResult, CertcryptError> {
        Issuer::check_submission(prepared)?;
        let commitments: Vec<LooseCommitment> =
            prepared.iter().map(|p| p.commitment.clone()).collect();
        // Fixed here so that a refusal can name the request it refuses.
        let request_id = match options.request_id.filter(|id| !id.is_empty()) {
            Some(id) => id,
            None => new_request_id().map_err(NodeError::randomness)?,
        };
        let response = match self
            .client
            .issue(
                &commitments,
                Some(&request_id),
                options.settlement_preferences.as_ref(),
            )
            .await
        {
            Ok(response) => response,
            Err(error) => {
                return Err(match error.request_id() {
                    Some(request_id) if error.outcome_unknown() => {
                        CertcryptError::Unconfirmed(Box::new(UnconfirmedSubmission {
                            request_id: request_id.to_owned(),
                            prepared: prepared.to_vec(),
                            settlement_preferences: options.settlement_preferences,
                            error,
                        }))
                    }
                    _ => error.into(),
                })
            }
        };
        if response.results.is_empty() {
            if let Some(state) = &response.state {
                return Err(NodeError::whole_request_refusal(state, &request_id).into());
            }
        }
        // An answer that names no member to track: the node may still have
        // accepted the submission, so it is reported for recovery.
        let handles = match self.issuer.handles_from_response(prepared, &response) {
            Ok(handles) => handles,
            Err(error) => {
                return Err(CertcryptError::Unconfirmed(Box::new(
                    UnconfirmedSubmission {
                        error: NodeError::untracked(error.to_string(), &request_id),
                        request_id,
                        prepared: prepared.to_vec(),
                        settlement_preferences: options.settlement_preferences,
                    },
                )))
            }
        };
        Ok(SubmitResult { response, handles })
    }

    /// Mint a signed certificate over the subjects and submit it: prepare and
    /// submit for one certificate, the call almost every integration needs.
    ///
    /// If the node may have accepted the submission although the call failed,
    /// the error is [`CertcryptError::Unconfirmed`] and carries the prepared
    /// commitment: submit it again with [`submit`](Self::submit) and its
    /// [`retry_options`](UnconfirmedSubmission::retry_options) rather than
    /// calling this again, which would sign a new commitment.
    ///
    /// Leave `consumed_quantity` at `"0"`: the figure the proof binds is
    /// resolved by the service.
    pub async fn issue(
        &self,
        request: PrepareRequest,
        settlement_preferences: Option<SettlementPreferences>,
    ) -> Result<IssueResult, CertcryptError> {
        let prepared = self.prepare(request).await?;
        let result = self
            .submit(
                std::slice::from_ref(&prepared),
                SubmitOptions {
                    settlement_preferences,
                    request_id: None,
                },
            )
            .await?;
        let handle = result
            .handles
            .into_iter()
            .next()
            .ok_or_else(|| IssuerError::Submit("submit returned no handle".into()))?;
        Ok(IssueResult {
            response: result.response,
            commitment: prepared.commitment,
            authorization_id: prepared.authorization_id,
            handle,
            collections: prepared.collections,
        })
    }

    /// List the emissions this integration has in flight since `since`
    /// (RFC 3339), to recover a lost handle instead of emitting again. Check
    /// `truncated` before treating the list as complete.
    pub async fn list_unresolved_emissions(
        &self,
        since: &str,
        limit: Option<u32>,
    ) -> Result<UnresolvedEmissions, CertcryptError> {
        self.ensure_activated().await?;
        Ok(self.client.list_unresolved_emissions(since, limit).await?)
    }

    /// Resolve an emission from its handle. Reads the one operation and never
    /// emits again.
    ///
    /// When the node no longer knows the operation (404), the emission is read
    /// by its capacity-evidence digest instead, which the issuer can always
    /// produce and which outlives any node.
    pub async fn resolve_emission(
        &self,
        handle: &EmissionHandle,
        options: ResolveOptions,
    ) -> Result<EmissionResolution, CertcryptError> {
        let resolution = self.resolve_emission_once(handle, options).await?;
        // A final result needs no further read of this operation, so the
        // upstream id kept for signing those reads goes. Resolving the handle
        // again registers it anew.
        if !matches!(resolution, EmissionResolution::Pending { .. }) {
            self.issuer.forget_upstream_id(&handle.operation_id);
        }
        Ok(resolution)
    }

    async fn resolve_emission_once(
        &self,
        handle: &EmissionHandle,
        options: ResolveOptions,
    ) -> Result<EmissionResolution, CertcryptError> {
        let context = options.verification_context.unwrap_or(VerificationContext {
            rules_version: self.issuer.rules_version().to_owned(),
            system_id: self.issuer.system_id().to_owned(),
        });
        // A process that only resolves has no binding yet, and every read would
        // go unsigned.
        self.ensure_activated().await?;
        self.issuer.register_handle(handle);

        let record = match self.client.get_operation(&handle.operation_id).await {
            Ok(record) => record,
            Err(e) if e.status() == Some(404) && !handle.independence_ref.is_empty() => {
                return self.resolve_by_commitment(handle, &context).await;
            }
            Err(e) => return Err(e.into()),
        };

        let mut node_state = record.state();
        let mut reason_code = record.reason_code().map(str::to_owned);
        let mut window = record.settlement_window.clone();

        let wait = options.wait.unwrap_or_default();
        let wants_wait = wait.max_attempts.unwrap_or(1) > 1
            || wait.max_wait_ms.is_some()
            || wait.strategy == Some(WaitStrategy::Auto);
        if wants_wait && !node_state.is_terminal() {
            match self
                .client
                .wait_for_operation(&handle.operation_id, &wait)
                .await
            {
                Ok(settled) => {
                    node_state = settled.state();
                    reason_code = settled.reason_code().map(str::to_owned);
                    if settled.settlement_window.is_some() {
                        window = settled.settlement_window;
                    }
                }
                // A wait that ends without a terminal state is not an error
                // here: the handle is still good, so the answer is pending.
                Err(e) if !e.is_final_read_error() => {}
                Err(e) => return Err(e.into()),
            }
        }

        match node_state {
            OperationState::Expired => Ok(EmissionResolution::Expired {
                node_state,
                reason_code: reason_code.unwrap_or_else(|| "expired".into()),
            }),
            OperationState::IndependentReady => {
                let verification_package = self
                    .client
                    .build_verification_package(
                        &handle.operation_id,
                        &context,
                        &handle.base_certificate,
                        &handle.capacity_evidence,
                        &WaitOptions::default(),
                    )
                    .await?;
                Ok(EmissionResolution::Independent {
                    node_state,
                    verification_package,
                    independence_ref: handle.independence_ref.clone(),
                })
            }
            state if state.is_terminal() => Ok(EmissionResolution::Rejected { node_state: state }),
            state => {
                let past_estimate = crate::client::is_past_settlement_estimate(
                    window.as_ref(),
                    self.client.now_ms(),
                );
                Ok(EmissionResolution::Pending {
                    node_state: state,
                    settlement_window: window,
                    past_estimate,
                })
            }
        }
    }

    async fn resolve_by_commitment(
        &self,
        handle: &EmissionHandle,
        context: &VerificationContext,
    ) -> Result<EmissionResolution, CertcryptError> {
        let record = self
            .client
            .get_emission_by_commitment(&handle.independence_ref)
            .await?;
        let state = record.state();
        if state == OperationState::Expired {
            return Ok(EmissionResolution::Expired {
                node_state: state,
                reason_code: record.reason_code.unwrap_or_else(|| "expired".into()),
            });
        }
        if state != OperationState::IndependentReady && state.is_terminal() {
            return Ok(EmissionResolution::Rejected { node_state: state });
        }
        // Both artifacts or nothing: a package without the settlement material
        // does not verify.
        let (OperationState::IndependentReady, Some(proof), Some(material)) = (
            &state,
            record.independence_proof.as_deref(),
            record.settlement_material.as_deref(),
        ) else {
            return Ok(EmissionResolution::Pending {
                node_state: state,
                settlement_window: None,
                past_estimate: false,
            });
        };
        let verification_package = assemble_verification_package(
            proof,
            material,
            &handle.base_certificate,
            &handle.capacity_evidence,
            context,
        )?;
        Ok(EmissionResolution::Independent {
            node_state: state,
            verification_package,
            independence_ref: handle.independence_ref.clone(),
        })
    }
}
