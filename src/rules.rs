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

//! The rules domains this SDK emits under, and their public rules.
//!
//! `rules_version` is carried in every artifact the SDK emits and is covered by
//! its signatures. What it asserts is that the artifact was produced under that
//! exact normative body: its subject-profile canonicalizations, its commitment
//! constructions, its signature algorithms and its settlement contract. None of
//! that is read from anywhere; it is written into this crate. So the SDK refuses
//! to emit under a domain it does not implement (`rules-domain/1` §14.2): such
//! an artifact would verify perfectly and attest to behavior that never
//! happened, and no verifier can detect it.

use std::collections::BTreeSet;
use std::sync::{LazyLock, RwLock};

use crate::subject::SUPPORTED_SUBJECT_PROFILES;

/// The rules domains this SDK implements.
///
/// Adding an entry means having implemented that rules domain, not having
/// decided to support it.
pub const SUPPORTED_RULES_VERSIONS: [&str; 2] = ["rules/2026-01", "rules/conformance"];

/// The subject profiles this SDK can canonicalize. A profile a rules domain
/// admits but this SDK does not implement is refused rather than approximated:
/// canonicalizing a subject under the wrong profile yields a commitment that is
/// well-formed and wrong.
pub const IMPLEMENTED_SUBJECT_PROFILES: [&str; 6] = SUPPORTED_SUBJECT_PROFILES;

/// The capacity-commitment TTL of a published rules domain, in seconds.
///
/// A public rule of the domain, not an issuer setting: the verifier requires
/// `expires_at == issued_at + ttl`, so it cannot be guessed. `None` for a domain
/// with no published TTL.
pub fn commitment_ttl_seconds(rules_version: &str) -> Option<u32> {
    match rules_version {
        "rules/2026-01" => Some(86_400),
        "rules/conformance" => Some(2_592_000),
        _ => None,
    }
}

/// Domains registered at runtime with [`register_rules_domain`].
static RUNTIME_RULES_VERSIONS: LazyLock<RwLock<BTreeSet<String>>> =
    LazyLock::new(|| RwLock::new(BTreeSet::new()));

/// Why a rules domain was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RulesDomainError {
    /// The name is empty.
    #[error("register_rules_domain requires a non-empty rules_version")]
    Empty,
    /// The name is not a rules domain.
    #[error("rules_version must start with \"rules/\", got \"{0}\"")]
    NotARulesDomain(String),
    /// This SDK does not implement the domain.
    #[error(
        "this SDK does not implement rules_version \"{requested}\". It implements: {implemented}. \
         rules_version is not a parameter: it asserts, in every artifact emitted and under its \
         signatures, that the artifact was produced under that exact normative body. Emitting \
         under rules this SDK does not implement would produce artifacts that verify correctly \
         and attest to behavior that never happened, which no verifier can detect \
         (rules-domain/1 §14.2). Use a rules_version this SDK implements, or an SDK that \
         implements that one."
    )]
    NotImplemented {
        /// The domain asked for.
        requested: String,
        /// The domains this SDK will emit under, comma-separated.
        implemented: String,
    },
}

/// Register a rules domain this SDK implements but does not publish.
///
/// For a deployment that runs under its own rules domain. Register it before
/// building an issuer: the check runs at construction. The registration lasts
/// for the life of the process.
///
/// Register only a domain whose canonicalization and settlement semantics this
/// SDK already implements, one that differs from a published domain in where it
/// settles, not in how artifacts are formed. Registering anything else produces
/// artifacts that verify correctly and attest to behavior that never happened.
/// Such a domain usually has no published TTL, so the issuer must also set
/// `commitment_ttl_seconds`.
pub fn register_rules_domain(rules_version: &str) -> Result<(), RulesDomainError> {
    if rules_version.is_empty() {
        return Err(RulesDomainError::Empty);
    }
    if !rules_version.starts_with("rules/") {
        return Err(RulesDomainError::NotARulesDomain(rules_version.to_owned()));
    }
    RUNTIME_RULES_VERSIONS
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(rules_version.to_owned());
    Ok(())
}

/// Every rules domain this SDK will emit under: published and registered, sorted.
pub fn implemented_rules_versions() -> Vec<String> {
    let runtime = RUNTIME_RULES_VERSIONS
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut all: BTreeSet<String> = runtime.clone();
    all.extend(SUPPORTED_RULES_VERSIONS.iter().map(|s| (*s).to_owned()));
    all.into_iter().collect()
}

/// Fail closed unless this SDK implements `rules_version`.
pub fn assert_rules_domain_implemented(rules_version: &str) -> Result<(), RulesDomainError> {
    let implemented = implemented_rules_versions();
    if implemented.iter().any(|v| v == rules_version) {
        return Ok(());
    }
    Err(RulesDomainError::NotImplemented {
        requested: rules_version.to_owned(),
        implemented: implemented.join(", "),
    })
}
