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

//! The README example, compiled and run, so it cannot drift from the API.

use certcrypt::base_certificate::*;
use certcrypt::keys::{IssuerKey, MasterSeed};

#[test]
fn the_readme_example_runs() -> Result<(), Box<dyn std::error::Error>> {
    let seed = MasterSeed::from_hex(&"42".repeat(32))?;
    let key = IssuerKey::derive(&seed, "issuer:example")?;

    let nonce_hex = generate_nonce_hex()?;
    let subjects = [SubjectInput::material(
        "subject.text/1",
        b"Invoice 2026-0042\n".to_vec(),
    )];
    let (resolved, _collections) = resolve_collection_subjects(&subjects, &nonce_hex)?;

    let minted = assemble_base_certificate(
        &key,
        &resolved,
        &PayloadParams {
            nonce_hex,
            issued_at: "2026-06-01T12:00:00Z".into(),
            system_id: "certcrypt".into(),
            rules_version: "rules/2026-01".into(),
            root_id: None,
            context: None,
        },
    )?;
    assert_eq!(minted.certificate_commitment_digest.len(), 64);
    Ok(())
}

/// The issuing example of the README, compiled; it is not run, because it needs
/// a node.
#[allow(dead_code)]
async fn the_readme_issuing_example_compiles(
    root_fingerprint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use certcrypt::{Certcrypt, EmissionResolution, Issuer, PrepareRequest};

    let seed = MasterSeed::from_hex(&std::env::var("CERTCRYPT_ISSUER_KEYSET_SEED")?)?;
    let issuer = Issuer::builder(seed, "rules/2026-01", "certcrypt", root_fingerprint)
        .integration_key(std::env::var("CERTCRYPT_ISSUER_INTEGRATION_KEY")?)
        .build()?;
    let certcrypt = Certcrypt::new(issuer, "http://127.0.0.1:4041");

    let issued = certcrypt
        .issue(
            PrepareRequest::new(vec![SubjectInput::material(
                "subject.text/1",
                b"Invoice 2026-0042\n".to_vec(),
            )]),
            None,
        )
        .await?;
    if let EmissionResolution::Independent {
        verification_package,
        ..
    } = certcrypt
        .resolve_emission(&issued.handle, Default::default())
        .await?
    {
        let _ = verification_package;
    }
    Ok(())
}
