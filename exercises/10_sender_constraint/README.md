# 10 Sender constraint: a token that only its client can use

A bearer token works for whoever holds it, and tokens leak: into access
logs, proxies, crash reports and HAR files. A sender-constrained token is
bound to a key, so a copy is useless without that key. The binding has to be
checked in every place it can be skipped. The chapter starts by replaying a
token from a log line, then builds DPoP (RFC 9449) from the thumbprint up:
the proof's type and key, the comparison with `cnf.jkt`, `ath`, the method,
the URI from configuration, the clock, a replay store that is atomic, fails
closed and does not forget, server nonces, and the downgrade to `Bearer`.
It compares the mutual-TLS alternative, runs the same attacks against
oauth4webapi to see what a library leaves to you, and ends with a resource
server that needs all of it.

## Exercises

| #   | Exercise                     | Kind   | The hole                                                        |
| --- | ---------------------------- | ------ | --------------------------------------------------------------- |
| 01  | `bearer_means_holder`        | forge  | a bearer token replayed from a leaked log line                  |
| 02  | `jwk_thumbprint`             | vector | the thumbprint hashed from the JWK as received                  |
| 03  | `proof_typ`                  | fix    | another JWT of the client's passed as a proof                   |
| 04  | `private_key_in_jwk`         | fix    | a private key in the proof header, silently stripped            |
| 05  | `forge_proof_only`           | forge  | a proof signed by the thief's own key, never compared           |
| 06  | `bind_cnf_jkt`               | fix    | `cnf.jkt` not compared with the proof key                       |
| 07  | `ath_required`               | fix    | a proof with no `ath`, or one for another token                 |
| 08  | `htu_configured_origin`      | fix    | `htu` compared with a URI built from `X-Forwarded-Host`         |
| 09  | `htu_normalized`             | fix    | a prefix test: `/accounts/4` accepted on `/accounts/42`         |
| 10  | `htm_exact`                  | fix    | a GET proof replayed as DELETE                                  |
| 11  | `iat_window`                 | fix    | a proof dated tomorrow                                          |
| 12  | `replay_atomic`              | fix    | get then set: two concurrent copies both pass                   |
| 13  | `store_fails_closed`         | fix    | a replay while the store is down                                |
| 14  | `full_store_refuses`         | fix    | a flood evicts a live `jti`                                     |
| 15  | `twenty_processes`           | choose | twenty memory stores accept one proof twenty times              |
| 16  | `server_nonces`              | fix    | a nonce with no age, so proofs are made for ever                |
| 17  | `bearer_downgrade`           | fix    | a bound token sent under `Bearer`                               |
| 18  | `store_last`                 | fix    | a broken copy burns the victim's `jti`                          |
| 19  | `mtls_binding`               | choose | certificate-bound tokens, and a certificate taken from a header |
| 20  | `real_oauth4webapi`          | fix    | what the library leaves to the caller                           |
| 21  | `mixed_dpop_resource_server` | fix    | the nonce challenge in a whole resource server                  |

## Specs

Status from [guides/spec-status.md](../../guides/spec-status.md). The RFC
text was read on 2026-12-14.

- RFC 9449, DPoP, sections 4.2, 4.3, 6, 6.1, 7, 7.1, 7.2, 9, 11.1, 11.2,
  11.3: RFC, stable (September 2023).
- RFC 7638, JWK thumbprint, section 3; RFC 8037 appendix A.3: RFC, stable.
- RFC 8705, mutual-TLS client authentication and certificate-bound access
  tokens, sections 3, 3.1, 6.2, 6.5: RFC, stable.
- RFC 7800, proof-of-possession key semantics (`cnf`), section 3: RFC, stable.
- RFC 6750, bearer tokens, sections 1.2 and 3.1; RFC 9068, JWT access
  tokens, section 4: RFC, stable.
- RFC 3986, sections 6.2.2 and 6.2.3; RFC 9110, sections 9.1 and 11.1: RFC,
  stable.

The 60 s age and 5 s skew of exercise 11 are this chapter's policy. RFC 9449
section 11.1 says "seconds or minutes" and gives no number.

## In real code

oauth4webapi (`validateJwtAccessToken`) checks the token, the proof's type,
signature, `htm`, `htu`, `ath` and key binding, and refuses a bound token sent
as `Bearer`. It still leaves to the caller `requireDPoP` (an unbound token
passes without it), an algorithm allowlist, the origin of the `Request` it is
given, the proof's `nonce`, and recording the `jti`. Its freshness window is
a fixed 300 seconds either side.
