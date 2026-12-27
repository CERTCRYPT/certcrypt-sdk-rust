# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| Latest `1.x` release | Yes |

## Reporting a Vulnerability

Please do not open public issues for security vulnerabilities.

Report security concerns by email to security@certcrypt.com.

Include:

- affected crate and version, or commit
- a clear description of the issue
- reproduction steps, if available
- potential impact

Please avoid including customer data, production credentials, private keys,
issuer seeds, capacity material or confidential third-party material in reports.

We will acknowledge valid reports as soon as practical and coordinate remediation
before public disclosure.

## Coordinated Disclosure

Please give us a reasonable opportunity to investigate and remediate security
issues before public disclosure.

Do not publish exploit details, proof-of-concept code, or operational indicators
before we have completed triage and remediation planning.

## Scope

Security-relevant areas include:

- subject canonicalization and commitments
- key derivation from the issuer's master seed
- certificate signing and the composite signature profile
- capacity evidence: pseudonyms, operation-key use and disclosure
- refusal of malformed or non-canonical input

## Out of Scope

- general product questions
- documentation corrections without security impact
- reports about systems not represented in this repository
- claims about semantic truth, legal validity, or factual correctness of
  certified content: these crates check form and signatures, not meaning

For non-security questions: opensource@certcrypt.com
