# 16 Signatures and workloads: proof for a message, a job or a claim

Not everything that authenticates is a person with a session. A webhook is a request that has to prove who sent it. A CI job needs a cloud role. An identity provider needs to tell an app that a session is gone. A credential has to show one claim and keep the rest hidden. I think the mistake behind all of these is the same one: the proof is checked, and nobody asks what it covers. A valid HTTP message signature can leave out the method. A nonce does nothing until the verifier writes it down. A cloud role that trusts GitHub with `repo:example-org/*` trusts every pull request in the organisation. A revocation event is no use if the request path never reads it. A Disclosure is no use unless its digest was signed, and a presentation proves nothing about this transaction until the verifier compares the nonce. The chapter starts with the RFC 9421 and AWS SigV4 test vectors, so you can see the bytes before the checks, then goes through each of those holes with a test that sends the attack, and ends with a signed webhook receiver that needs three of them at once.

## Exercises

| #   | Exercise                   | Kind   | The hole                                                                       |
| --- | -------------------------- | ------ | ------------------------------------------------------------------------------ |
| 01  | `signature_base`           | vector | a signature base with no `@signature-params` line (RFC 9421 B.2.5 and B.2.6)   |
| 02  | `covered_components`       | fix    | a valid signature that does not cover `@method`                                |
| 03  | `created_and_nonce`        | fix    | a nonce that is required and never recorded                                    |
| 04  | `sigv4_signing_key`        | vector | a SigV4 key derived through the region only (AWS Glacier example)              |
| 05  | `github_oidc_trust_policy` | fix    | `sub` matched with `repo:example-org/*`                                        |
| 06  | `caep_session_revoked`     | wire   | a session-revoked event recorded and never read                                |
| 07  | `sd_jwt_disclosures`       | fix    | every Disclosure merged, whether or not the issuer signed its digest           |
| 08  | `sd_jwt_key_binding`       | fix    | a Key Binding JWT with its `nonce` never compared                              |
| 09  | `mixed_signed_webhook`     | mixed  | a body not checked against `Content-Digest`, a nonce not recorded, a `===` MAC |

The helpers the exercises share are in `message_signatures/` (a small RFC 9421 parser and signer), `jws/` (compact ES256) and `sd_jwt/` (an issuer and a holder). They are not exercises. Transaction Tokens are in `17_latest`, because the draft is still moving.

## Specs

Status as of 2026-12.

| Spec                                             | Status                                                                                   |
| ------------------------------------------------ | ---------------------------------------------------------------------------------------- |
| RFC 9421, HTTP Message Signatures                | RFC, Proposed Standard, February 2024                                                    |
| RFC 9530, Digest Fields                          | RFC, Proposed Standard, February 2024                                                    |
| RFC 8417, Security Event Token (SET)             | RFC, July 2018                                                                           |
| RFC 8935, push-based SET delivery                | RFC, stable                                                                              |
| OpenID Shared Signals Framework 1.0 and CAEP 1.0 | final, approved September 2025                                                           |
| RFC 9901, Selective Disclosure for JWTs (SD-JWT) | RFC, Proposed Standard, November 2025                                                    |
| AWS Signature Version 4                          | AWS documentation, not an RFC; the Glacier example is CC BY-SA 4.0                       |
| GitHub Actions OpenID Connect reference          | GitHub documentation; the `sub` format changed for repositories created after 2026-07-15 |

The `sub` shapes in exercise 05 are the ones GitHub documents for repositories created before 2026-07-15. A newer repository has `repo:OWNER@OWNER-ID/REPO@REPO-ID:...` with the same structure after the repository part.

## In real code

Use `@sd-jwt/core` for SD-JWT. I read version 0.25.1: `verify` checks the Key Binding JWT only when you pass `keyBindingNonce`, the audience only when you pass `expectedKeyBindingAudience`, and the age only when you pass `keyBindingMaxAgeSeconds`, so whatever you leave out of the options is not checked. It still leaves to you where the nonce comes from and that it is single use, which issuers you trust, and a revocation check. `@smithy/signature-v4` does the SigV4 signing, and the role's trust policy lives in your cloud account, outside any library.
