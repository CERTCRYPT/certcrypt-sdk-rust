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

//! The messages an issuer signs to authenticate itself to its node.
//!
//! These are private signing domains of the issuer–node–service channel, not
//! public protocol identifiers: no normative spec defines them and no verifier
//! evaluates them. Each keeps a signature from being valid as anything else the
//! same key signs. The service verifies these exact strings, so they never
//! change.

use sha3::{Digest, Sha3_256};
use url::Url;

/// Domain of the per-request issuer proof.
pub const ISSUER_AUTH_DOMAIN: &str = "certcrypt:issuer-auth:1";
/// Domain of the issuer's half of a read.
pub const READ_DOMAIN: &str = "certcrypt:read:2";
/// Domain of the possession proof sent at activation.
pub const ACTIVATE_DOMAIN: &str = "certcrypt:activate:1";

/// Why a request could not be described for signing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("cannot sign a request to \"{url}\": {reason}")]
pub struct RequestUrlError {
    /// The URL given.
    pub url: String,
    /// Why it was refused.
    pub reason: String,
}

/// The message the issuer's leaf signs for one request:
/// `certcrypt:issuer-auth:1|<challenge>|<host>|<METHOD> <path?query>|<sha3-256 hex of the body>`.
///
/// The node rebuilds it from the request it receives, so a proof captured in
/// transit is good only for repeating that very request, not another route,
/// body or node. `host` carries the port only when it is not the scheme's
/// default, as an HTTP client sends it.
pub fn issuer_auth_message(
    challenge: &str,
    method: &str,
    url: &str,
    body: &[u8],
) -> Result<String, RequestUrlError> {
    let parsed = Url::parse(url).map_err(|e| RequestUrlError {
        url: url.to_owned(),
        reason: e.to_string(),
    })?;
    let host = parsed.host_str().ok_or_else(|| RequestUrlError {
        url: url.to_owned(),
        reason: "the URL has no host".into(),
    })?;
    // `Url::port` is `None` for the scheme's default port.
    let host = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let mut path = parsed.path().to_owned();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    let digest = hex::encode(Sha3_256::digest(body));
    Ok(format!(
        "{ISSUER_AUTH_DOMAIN}|{challenge}|{host}|{} {path}|{digest}",
        method.to_ascii_uppercase()
    ))
}

/// The message both halves of a read sign: the domain, the issuer's per-read
/// challenge and the resource read.
pub fn read_message(challenge: &str, resource: &str) -> String {
    format!("{READ_DOMAIN}|{challenge}|{resource}")
}

/// The message the activation leaf signs. It binds the activation code and the
/// key-set root together, so a captured signature cannot be replayed against
/// another root or another code.
pub fn activation_message(code: &str, holder_key_set_root: &str) -> String {
    format!("{ACTIVATE_DOMAIN}|{code}|{holder_key_set_root}")
}
