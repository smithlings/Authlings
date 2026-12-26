# Chapters

| Chapter                      | Covers                                                                                                    |
| ---------------------------- | --------------------------------------------------------------------------------------------------------- |
| 01_foundations               | RFC 2119 words, strict base64url, UTF-8 and JSON, CSPRNG tokens, constant-time compare, HMAC, HKDF        |
| 02_password_storage          | from unsalted SHA-256 to Argon2id: salts, PBKDF2, bcrypt's limits, scrypt, PHC strings, pepper, migration |
| 03_password_policy           | NIST SP 800-63B-4 rules, blocklists, breached-password checks, enumeration, throttling                    |
| 04_http_auth                 | 401 and 403, Basic, Bearer grammar, duplicate headers, error codes, Digest                                |
| 05_sessions_and_browsers     | cookie attributes and prefixes, fixation, timeouts, logout, CSRF, Fetch Metadata, CORS                    |
| 06_otp_and_mfa               | HOTP and TOTP vectors, drift, replay, rate limits, recovery codes, push fatigue, step-up                  |
| 07_jose                      | JWS by hand, `alg` attacks, key confusion, `kid`, `crit`, claims, typing, JWE, JWKS, jose                 |
| 08_oauth                     | `state`, redirect URIs, PKCE, mix-up, refresh rotation, audiences, device grant, openid-client            |
| 09_openid_connect            | ID token validation, `nonce`, `azp`, `at_hash`, identity by `iss` and `sub`, logout tokens                |
| 10_sender_constraint         | DPoP proofs, thumbprints, `ath`, `htu`, replay stores, server nonces, mTLS binding, oauth4webapi          |
| 11_webauthn                  | clientDataJSON, origin and RP ID, flags, signatures, COSE keys, sign counts, @simplewebauthn/server       |
| 12_authorization             | BOLA, BFLA, mass assignment, RBAC, ABAC, default deny, ReBAC, confused deputy, macaroons, Cedar           |
| 13_account_lifecycle         | reset tokens, Host header poisoning, Unicode collisions, magic links, session revocation                  |
| 14_pki_and_transport         | SAN matching, wildcards, path validation, key usage, mTLS identity, CT proofs, ACME, SPIFFE               |
| 15_federation_and_enterprise | SAML signature wrapping, toy Kerberos and NTLM relay, LDAP binds, RADIUS, SCIM, SSH certificates          |
| 16_signatures_and_workloads  | HTTP Message Signatures, AWS SigV4, CI OIDC trust policies, Security Event Tokens, SD-JWT                 |
| 17_latest                    | drafts and new RFCs, each pinned to a revision, rebuilt when standards move                               |

Each chapter has a README with its background, the specs it cites and their status, and the
library production code uses for it.
