# 07 JOSE: signed tokens

A JWT is three base64url strings. Anyone can read the middle one, and everything that makes it a credential is in how the verifier treats the first and the last. I wrote this chapter around the mistakes verifiers keep making: reading the algorithm from the token, using a public key as an HMAC secret, trusting a key or a URL the token carries, a lookup built from `kid`, a clock that fails open, a comparison that is a substring test, and a key cache that never lets go of a key the issuer removed. Each exercise is one of those holes with a test that sends the attack. The first exercises build the signing input and a verifier by hand with WebCrypto so you can see the bytes. `25_real_jose` then configures the jose library and runs the chapter's attacks against it, to show what it refuses by default and what it leaves to you.

## Exercises

| #   | Exercise                    | Kind   | The hole                                                            |
| --- | --------------------------- | ------ | ------------------------------------------------------------------- |
| 01  | `signing_input`             | vector | a segment re-serialised before it is MACed                          |
| 02  | `verify_hs256`              | fix    | a MAC over the payload only, so the header can be swapped           |
| 03  | `decode_is_not_verify`      | fix    | the result of `crypto.subtle.verify` dropped                        |
| 04  | `forge_alg_none`            | forge  | `nOnE` past a banned-name list                                      |
| 05  | `refuse_alg_none`           | fix    | a guard and a dispatch that read `alg` differently                  |
| 06  | `forge_key_confusion`       | forge  | an RS256 public key used as an HS256 secret                         |
| 07  | `algorithm_allowlist`       | fix    | the library's algorithm table used instead of the caller's list     |
| 08  | `one_key_one_algorithm`     | fix    | an allowlist with HS256 and RS256, and a key not bound to either    |
| 09  | `embedded_jwk`              | fix    | the `jwk` header used as the verification key                       |
| 10  | `jku_x5u_ssrf`              | fix    | the `jku` URL fetched                                               |
| 11  | `kid_sanitize`              | fix    | `kid` joined into a file path                                       |
| 12  | `crit_header`               | fix    | an unknown critical header ignored                                  |
| 13  | `psychic_signature`         | fix    | ECDSA with r = s = 0 (CVE-2022-21449)                               |
| 14  | `time_claims_skew`          | fix    | a leeway in milliseconds compared with seconds                      |
| 15  | `nan_clock_fails_open`      | fix    | a NaN clock or claim that makes `now >= exp` false                  |
| 16  | `iss_exact_aud_contains`    | fix    | a substring test for `iss` and `aud`                                |
| 17  | `explicit_typing`           | fix    | a refresh token or ID token taken as an access token                |
| 18  | `strict_segments`           | fix    | a re-spelled segment slipping past a token denylist                 |
| 19  | `payload_is_readable`       | fix    | a whole user record spread into the claims                          |
| 20  | `card_scanner_snowflake`    | fix    | a Luhn check that flags one user ID in ten                          |
| 21  | `jwks_stale_window`         | choose | a stale-if-error window with no end                                 |
| 22  | `jwks_unknown_kid_cooldown` | fix    | a key set refetched for every unknown `kid`                         |
| 23  | `jwks_symmetric_keys`       | fix    | an `oct` key imported from a public key set                         |
| 24  | `revocation_jti`            | fix    | a revocation store that fails open                                  |
| 25  | `real_jose`                 | fix    | jose configured with no issuer, audience, type or cache limit       |
| 26  | `mixed_access_token`        | mixed  | Bearer parsing, segment spelling and duplicate members in one route |

The JWE compression limit, `typ` as a media type and the compact-only rule are in `17_latest`, because they come from RFC 8725bis, which is still a draft.

## Specs

Status as of 2026-12.

| Spec                                               | Status                                                         |
| -------------------------------------------------- | -------------------------------------------------------------- |
| RFC 7515 (JWS), 7516 (JWE), 7517 (JWK), 7518 (JWA) | RFC, stable                                                    |
| RFC 7519 (JWT)                                     | RFC, stable                                                    |
| RFC 8725, JWT Best Current Practices               | RFC; draft-ietf-oauth-rfc8725bis-10 is in the RFC Editor queue |
| RFC 9068, JWT profile for access tokens            | RFC, stable                                                    |
| RFC 6750, Bearer tokens                            | RFC, stable                                                    |
| RFC 5861, stale-if-error                           | RFC, stable                                                    |
| RFC 4648, base64url                                | RFC, stable                                                    |
| OpenID Connect Core 1.0 and Discovery 1.0          | final                                                          |
| FIPS 186-5, ECDSA verification                     | final                                                          |

## In real code

Use jose. It refuses `none`, keys of the wrong type, `jwk`, `jku` and `x5u` headers, unknown `crit`, all-zero ECDSA signatures, and `oct` or private keys from a remote key set. It still leaves to you the issuer, audience and `typ` you expect, a required `exp`, a finite `cacheMaxAge`, revocation by `jti`, and everything you put in a payload.
