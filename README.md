# CERTCRYPT SDK for Rust

Official Rust SDK for integrating with CERTCRYPT infrastructure to produce certification artifacts that can reach `Independent`.

CERTCRYPT is infrastructure that makes certification independently verifiable under public rules. Selected artifacts can reach `Independent` through `Proof of Independence`, a structural result, so later verification no longer depends on the issuer's live systems.

The issuer remains responsible for issuing the base certificate and controlling the original material. CERTCRYPT does not validate semantic truth, does not decide whether document content is true, and does not custody the original material.

## Install

```toml
[dependencies]
certcrypt-sdk = "1.0"
```

The library is named `certcrypt`. Requires Rust 1.87 or newer.

**You will need credentials to issue.** The SDK signs client-side, but an issuer's
key-set root has to be authorized before anything it emits can reach `Independent`.
Get yours at **[console.certcrypt.com](https://console.certcrypt.com)**.

## What the SDK does

It builds, on the issuer's side, the artifacts an issuer emits:

| Module | What it builds |
| --- | --- |
| `subject` | `canonical_bytes(subject)` for the binary, text, email, collection, AI decision and context snapshot profiles, and the salted subject commitment |
| `collection_merkle` | A collection descriptor over ordered leaves, and the proof that one element belongs to it |
| `ai_decision` | A salted, multimodal AI decision record whose parts can be opened one at a time |
| `keys` | The certificate-signing key and the operation-key tree, from one 32-byte master seed |
| `base_certificate` | A signed base certificate, and a context snapshot certificate |
| `capacity_evidence` | Zero-data capacity evidence for one certificate |
| `commitment_inclusion` | The proof that a commitment is in a settled subtree |
| `issuance` | `Certcrypt`: activation, issuance and resolution of an emission to its verification package |
| `client` | The node client: submissions, reads, waits scheduled on the settlement window, and the verification package |
| `retry` | When a failed request is retried, and for how long |
| `issuer` | The issuer without network I/O: its activation, the proofs it signs for each request and each read, and each certificate signed with its capacity evidence, ready to submit |
| `emission` | The prepared commitment, and the handle that resolves an emission later |
| `wire` | The node's request and response types |
| `stores` | The leaf store the unlinkable mode needs, and an optional cache for the Level-1 binding |
| `rules` | The rules domains the SDK emits under, and their commitment TTLs |

Every byte these produce is held to the published conformance vectors of
[certcrypt-conformance](https://github.com/CERTCRYPT/certcrypt-conformance), the
same vectors the JavaScript and Python SDKs and the verifier toolkits are held to.
The wire format and the signatures come from
[certcrypt-protocol-core](https://github.com/CERTCRYPT/certcrypt-protocol-core).

### The signing key stays with the issuer

The issuer signs its own certificates, client-side, with keys derived from a seed
it holds. CERTCRYPT never receives that seed and never signs on an issuer's behalf.
Anyone who obtains the seed can issue as that issuer, so keep it out of logs,
source control and anything shipped to end users.

### Zero-data capacity evidence

Capacity evidence names the holder, pool and authorization only by pseudonyms
scoped to one operation; the stable identifiers never appear in it. In the
default stable mode every commitment is signed with the same operation key; in
the unlinkable mode each one is signed with a key never used before. In both
modes the evidence carries the root of the issuer's key set in clear, so whoever
holds two artifacts signed under the same authorized key set can tell that
they share it.

## Example

```rust
use certcrypt::base_certificate::*;
use certcrypt::keys::{IssuerKey, MasterSeed};

let seed = MasterSeed::from_hex(&std::env::var("CERTCRYPT_ISSUER_KEYSET_SEED")?)?;
let key = IssuerKey::derive(&seed, "issuer:example")?;

let nonce_hex = generate_nonce_hex()?;
let subjects = [SubjectInput::material("subject.text/1", b"Invoice 2026-0042\n".to_vec())];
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
println!("{}", minted.certificate_commitment_digest);
```

## Issuing

`Certcrypt` is the issuance surface: build an `Issuer` from the seed and your
onboarding values, and point it at your node.

```rust
use certcrypt::keys::MasterSeed;
use certcrypt::{Certcrypt, EmissionResolution, Issuer, PrepareRequest, SubjectInput};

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
// Persist `issued.handle` next to the certificate, then, later:
if let EmissionResolution::Independent { verification_package, .. } =
    certcrypt.resolve_emission(&issued.handle, Default::default()).await?
{
    // Hand `verification_package` to whoever verifies.
}
```

The first call activates the integration with its key; activating again is an
idempotent replay, so a restart needs nothing persisted. `issue` signs the
certificate and its capacity evidence, then submits them; `prepare` and `submit`
split the two, so several certificates travel in one request. To retry a failed
send, submit the same prepared commitment again under the same `request_id`:
preparing the same material again signs a second commitment for one certificate.
When the node may already have accepted a submission whose call failed, the error
is `CertcryptError::Unconfirmed`. It keeps the prepared commitments, the
`request_id` and the settlement preferences, and
`submit(unconfirmed.prepared(), unconfirmed.retry_options())` sends the same
request again; a refusal that settles the submission stays `CertcryptError::Node`.
The default transport does not follow redirects: point the client at the node's
final address.

A handle resolves its emission at any later time, from any process, without
emitting again. While the emission settles, `resolve_emission` reports it as
pending with the window the node expects, so a reconciler knows when to come back.
If the node no longer knows the operation, the emission is found by the digest of
its capacity evidence, which outlives any node.

A wait (`resolve_emission` with `WaitOptions`, or `NodeClient::wait_for_operation`)
sleeps until the window the node reported closes, then checks at the window's
polling interval up to the operator's expected settlement instant, and at that
interval while the settlement waits for irreversibility: two seconds for the fast windows
(`close_5s` and `close_30s`), five seconds for every other window profile. Concurrent
waits in one process on emissions of the same submission set share their reads when
they go through the same client: at each check one wait reads and the others reuse
what it saw while nothing has changed, and each reads its own record once the state
moves. Every wait keeps its own schedule and bounds and returns its own record.

The client retries what is transient and nothing else: a pause the node asks for is
waited out exactly, other failures back off with jitter until a time budget runs
out, and every retry of a submission is the same request, so it is never counted
twice. `Issuer` itself performs no network I/O; use it directly to issue over a
transport of your own.

The SDK refuses to emit under a rules domain it does not implement, because such an
artifact would verify and still attest to behavior that never happened.

## Portable emission handles

Use `export_emission_handle` to obtain a JSON object and `import_emission_handle` to restore it in another application. Preserve the entire object, including collection descriptors and ordered leaf hashes. The optional upstream operation ID travels with the local ID. Store handles with the same access controls as the certificate.

Resume the operation with the restored handle and the same issuer identity. Importing a handle does not verify its contents or submit a certificate. An ambiguous member index is an error. Reconcile the operation before retrying a submission.

Use `prepare` for automatic leaf allocation. With `mint_verifiable_certificate` you must supply a fresh nonce and operation salt and allocate a distinct leaf per certificate in unlinkable mode.

## Development

```bash
git clone https://github.com/CERTCRYPT/certcrypt-sdk-rust
git clone https://github.com/CERTCRYPT/certcrypt-protocol-core
git clone https://github.com/CERTCRYPT/certcrypt-conformance
cd certcrypt-sdk-rust && bash scripts/ci.sh
```

`scripts/ci.sh` runs formatting, clippy with warnings denied, the tests and the
documentation with warnings denied. The conformance suites fail when the vectors
cannot be found, rather than pass without checking anything.

## CERTCRYPT boundary

- not a claim of factual truth
- not a validator of correctness
- not a custodian of documents
- not blockchain notarization
- not a trust badge

## Boundary of this SDK

- not a replacement for the issuer's own certificate issuance logic
- not a verifier
- not a source of proof validity
- not a document custody library
- not a semantic validator of legal or factual claims

## Public Specifications

Public specifications and technical documentation: https://docs.certcrypt.com

## License

Copyright 2025-2026 CERTCRYPT, Inc., its affiliates or licensors. All rights reserved.

Licensed under the Apache License, Version 2.0. See [`LICENSE`](LICENSE) for the full text.

## Contact

Website: https://certcrypt.com  
Docs: https://docs.certcrypt.com  
Blog: https://blog.certcrypt.com  
Open source: opensource@certcrypt.com
