# Credits

These are the sources this repo was built from: the specs each exercise
cites, the advisories and write-ups behind its attacks, and the libraries
it depends on. Nothing was copied except RFC test vectors, which are marked
where they sit.

## Format

- [rustlings](https://github.com/rust-lang/rustlings): small broken
  programs, a watch mode, and the `I AM NOT DONE` marker.
- [golings](https://github.com/smithlings/golings) and
  [typescriptlings](https://github.com/smithlings/typescriptlings): the
  layout, and the runner this one started from.

## Where the mistakes came from

A good number of the mistakes talked about in this repository actually come from my own
experiences, working on projects of my own and seeing what mistakes others have madee, etc.

The mistakes covered here are not exhaustive so of course make sure to look out for stuff outside
of what is covered. More importantly I think we need to start being able to build the right
mental models for people to understand auth and not just watch a bunch of tutorials and call it a day.
The unfortunate fact of the matter is that auth is a complicated topic with many layers of information
that needs to be known. The issue I feel is that institutions and common resources talk about "how secure"
and not really "secure how" (beyond the application of auth).

I think there's a much bigger problem with how we teach and practise software engineering. Too often, people are taught to follow standards, documentation and security advice without understanding why those rules exist in the first place. This creates a culture of blind compliance, where people can implement something correctly on paper without actually solving the problem it was meant to address. I don't think this is something to look down on individuals for; there are institutional, corporate and systemic failures contributing to these mental models. We're teaching people to memorise engineering practices rather than understand the reasoning behind them, and I think that needs to change if we want to produce professionals who can actually think critically about the systems they build.

## Test vectors copied verbatim

`kit/vectors/` holds values copied from RFC text, one file per RFC, each
citing its section with a link. They are tested against `node:crypto` and
WebCrypto.

- RFC 4231, section 4, HMAC-SHA-256 rows of test cases 1 to 7:
  `kit/vectors/rfc4231.ts`.
- RFC 5869, Appendix A, test cases 1 to 3: `kit/vectors/rfc5869.ts`.
- WebAuthn Level 3, section 16, example ceremonies:
  `kit/vectors/webauthn3.ts`.
- RFC 9421, Appendix B, test vectors:
  `exercises/16_signatures_and_workloads/01_signature_base/rfc9421_vectors.ts`.
- The AWS Signature Version 4 example values from the Amazon Glacier
  documentation, in
  `exercises/16_signatures_and_workloads/04_sigv4_signing_key/aws_glacier_example.ts`.
  Those values are Amazon's, published under CC BY-SA 4.0, and are
  attributed in the file. Only the example values are copied.

## Sources by chapter

Each chapter lists the RFCs and other specs it cites (with the section),
the CVEs, advisories and write-ups behind its attacks, and anything else
read to write it.

### 01_foundations

Specifications:

- RFC 2119 section 3 and RFC 8174 section 2, key words in RFCs.
  https://www.rfc-editor.org/rfc/rfc2119 https://www.rfc-editor.org/rfc/rfc8174
- RFC 6749, OAuth 2.0, sections 4.1.1, 10.10, 10.12.
  https://www.rfc-editor.org/rfc/rfc6749
- RFC 4648, Base-N Encodings, sections 3.5 and 5.
  https://www.rfc-editor.org/rfc/rfc4648
- RFC 7515 (JWS) section 2, RFC 7518 (JWA) section 3.2, RFC 7519 (JWT)
  section 4. https://www.rfc-editor.org/rfc/rfc7515
  https://www.rfc-editor.org/rfc/rfc7518 https://www.rfc-editor.org/rfc/rfc7519
- RFC 8725, JWT Best Current Practices, section 3.7 (UTF-8).
  https://www.rfc-editor.org/rfc/rfc8725
- RFC 3629, UTF-8, section 3. https://www.rfc-editor.org/rfc/rfc3629
- RFC 8259, JSON, sections 4 and 8.1. https://www.rfc-editor.org/rfc/rfc8259
- RFC 4086, Randomness Requirements for Security, section 6.1.3.
  https://www.rfc-editor.org/rfc/rfc4086
- RFC 2104, HMAC, sections 2 and 3. https://www.rfc-editor.org/rfc/rfc2104
- RFC 4231, section 4, and RFC 5869, section 3.2 and appendix A (test
  vectors used through `kit/vectors/`). https://www.rfc-editor.org/rfc/rfc4231
  https://www.rfc-editor.org/rfc/rfc5869
- RFC 8264, PRECIS Framework, sections 7 and 9.17, and RFC 8265, section 3.3.
  https://www.rfc-editor.org/rfc/rfc8264 https://www.rfc-editor.org/rfc/rfc8265
- FIPS 180-4, Secure Hash Standard, section 5.1.1 (padding) and 6.2.2
  (SHA-256), the basis of `12_forge_length_extension/sha256.ts`.
  https://csrc.nist.gov/pubs/fips/180-4/upd1/final

Advisories and write-ups:

- CVE-2017-12635, Apache CouchDB duplicate `roles` keys (exercise 05).
- CVE-2019-10744, lodash `defaultsDeep` prototype pollution (exercise 06).
- CVE-2025-7783 / GHSA-fjxv-7rqg-78g4, form-data multipart boundaries from
  `Math.random` (exercise 07). The generator in 07 is `java.util.Random`'s
  48-bit LCG, chosen so the attack fits a 65,536-step loop.
- CVE-2009-3875, Java `MessageDigest.isEqual` timing attack (exercises 09, 10).
- Thai Duong and Juliano Rizzo, "Flickr's API Signature Forgery
  Vulnerability", 2009 (exercise 12, length extension).
- Spotify, "Creative usernames and Spotify account hijacking", June 2013
  (exercise 15).
- My post "Blind compliance", grmlfolio, 2026-11-10 (exercise 01).
- Node.js `crypto` documentation for `timingSafeEqual`, `hkdfSync` and
  `createHmac`; behaviour of `Buffer.from(s, "base64url")` and
  `TextDecoder` checked against Node 26.

### 02_password_storage

Specifications:

- RFC 9106, Argon2, sections 1, 3.1, 4, 5.1 to 5.3 (vectors), 7.
  https://www.rfc-editor.org/rfc/rfc9106
- RFC 7914, scrypt, sections 2, 5, 6, 11 (PBKDF2-HMAC-SHA-256 vector) and
  12 (scrypt vector). https://www.rfc-editor.org/rfc/rfc7914
- RFC 8018, PKCS #5 v2.1, section 5.2. https://www.rfc-editor.org/rfc/rfc8018
- RFC 8265, PRECIS Framework: Preparation, Enforcement, and Comparison of
  Internationalized Strings, section 4.2.2 (OpaqueString).
  https://www.rfc-editor.org/rfc/rfc8265
- NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and
  Authenticator Management, section 3.1.1.2.
  https://pages.nist.gov/800-63-4/sp800-63b.html
- C2SP phc-strings (PHC string format, B64, Argon2 encoding with `keyid`).
  https://github.com/C2SP/C2SP/blob/main/phc-strings.md
- OWASP Password Storage Cheat Sheet (Argon2id, scrypt, bcrypt, PBKDF2
  minimums, salting, peppering, shucking, Upgrading Legacy Hashes).
  https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- OWASP Authentication Cheat Sheet, Authentication Responses (timing).
  https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html

Advisories and write-ups:

- CVE-2013-1443 and the Django security release of 2013-09-15: long
  password denial of service in PBKDF2 authentication.
- Okta AD/LDAP Delegated Authentication, username above 52 characters
  security advisory, 2024-11-01: bcrypt cache key truncation.
- Sam Croley, "What the Shuck?", DEF CON 2020 (linked from the OWASP
  cheat sheet).
- Node.js `crypto.argon2Sync`, `scryptSync`, `pbkdf2Sync` (v26 documentation
  and source, parameter names and the scrypt `maxmem` rule measured locally).

My sources:

- "Blind compliance" (my blog): the story of choosing a password hash
  because a checklist said so. Credited as a source; nothing imports it.

### 03_password_policy

Specifications:

- NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and
  Authenticator Management, sections 3.1.1.2 (length, code points, no
  composition rules, no periodic change, blocklist, NFC) and 3.2.2 (rate
  limiting, at most 100 consecutive failures, waits of 30 seconds up to an
  hour). https://pages.nist.gov/800-63-4/sp800-63b.html
- Have I Been Pwned API v3, Pwned Passwords range endpoint (k-anonymity,
  5 hex characters of SHA-1, `Add-Padding`).
  https://haveibeenpwned.com/API/v3
- OWASP Authentication Cheat Sheet, Authentication Responses and
  Account Lockout. https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- OWASP Credential Stuffing Prevention Cheat Sheet.
  https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html
- CWE-204, Observable Response Discrepancy. https://cwe.mitre.org/data/definitions/204.html
- RFC 5737, documentation address blocks (203.0.113.0/24, 198.51.100.0/24).
  https://www.rfc-editor.org/rfc/rfc5737

My sources:

- "Blind compliance" (my blog): asking what attack each rule stops.
  Credited as a source; nothing imports it.

### 04_http_auth

Specifications:

- RFC 9110, HTTP Semantics (STD 97), sections 5.3, 11.1, 11.4, 11.6.1, 11.6.2, 15.5.2, 17.16.1. https://www.rfc-editor.org/rfc/rfc9110
- RFC 7617, The Basic HTTP Authentication Scheme, sections 2, 2.1, 4. https://www.rfc-editor.org/rfc/rfc7617
- RFC 7616, HTTP Digest Access Authentication, sections 3.4.1, 3.4.2, 3.9.1, 5.2. https://www.rfc-editor.org/rfc/rfc7616
- RFC 6750, OAuth 2.0 Bearer Token Usage, sections 2.1, 2.3, 3, 3.1, 5.3. https://www.rfc-editor.org/rfc/rfc6750
- RFC 9700, Best Current Practice for OAuth 2.0 Security (BCP 240), section 4.3.2. https://www.rfc-editor.org/rfc/rfc9700
- RFC 5234, ABNF, section 2.3 (case-insensitive strings), read for the Bearer scheme match. https://www.rfc-editor.org/rfc/rfc5234
- CWE-204 Observable Response Discrepancy, CWE-209 Generation of Error Message Containing Sensitive Information, CWE-532 Insertion of Sensitive Information into Log File. https://cwe.mitre.org/

Libraries:

- oauth4webapi 3.8.9 by Filip Skokan: `validateJwtAccessToken`, read in source for the "In real code" line.

Ideas from my own libraries (credited as sources only): the strict Bearer grammar, the duplicate Authorization refusal and the uniform error response came out of the error-hygiene and header-parsing tests in Lacewing and the request checks in Antlion.

### 05_sessions_and_browsers

Specifications:

- RFC 6265bis draft -22 (draft-ietf-httpbis-rfc6265bis), Cookies: HTTP State Management Mechanism, sections 4.1.2.6, 4.1.2.7, 4.1.3, 4.2.2, 5.8.3, 8.2, 8.4, 8.6, 8.8.1. https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/
- WHATWG Fetch Standard, sections 3.2 (Origin header), 3.3.3, 3.3.5 (CORS protocol and credentials), and the notes on CORS and HTTP caches. https://fetch.spec.whatwg.org/
- Fetch Metadata Request Headers, section 2.3 (Sec-Fetch-Site). https://www.w3.org/TR/fetch-metadata/
- NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management, sections 2.1.3, 2.2.3, 2.3.3, 5.1, 5.1.1, 5.2. https://pages.nist.gov/800-63-4/sp800-63b/

Guidance:

- OWASP Session Management Cheat Sheet: session ID entropy, renewal after a privilege change, idle and absolute timeouts, logout, web storage. https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- OWASP Cross-Site Request Forgery Prevention Cheat Sheet: synchronizer token pattern, Fetch Metadata policy, login CSRF. https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html

Prior work:

- My Lacewing cookie helper and README gave the ideas for refusing duplicate cookie names, never offering `SameSite=None`, and keeping tokens out of `localStorage`.

### 06_otp_and_mfa

Specifications:

- RFC 4226, HOTP: An HMAC-Based One-Time Password Algorithm, section 5.3
  (dynamic truncation), section 7.3 (delay or lockout across login sessions)
  and Appendix D (test values, copied verbatim into exercise 01).
  https://www.rfc-editor.org/rfc/rfc4226
- RFC 6238, TOTP: Time-Based One-Time Password Algorithm, sections 4.2 and 5.2,
  and Appendix B (test values, copied verbatim into exercise 02).
  https://www.rfc-editor.org/rfc/rfc6238
- RFC Errata ID 2866 for RFC 6238 (per-mode secrets in Appendix B).
  https://www.rfc-editor.org/errata/eid2866
- NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and
  Authenticator Management, sections 3.1.2.2 (look-up secrets), 3.1.3 (out-of-band
  devices, number matching), 3.1.4.2 (single-factor OTP verifiers), 3.2.2 (rate
  limiting) and 4.2.1.1 (saved recovery codes).
  https://pages.nist.gov/800-63-4/sp800-63b.html
- RFC 9470, OAuth 2.0 Step Up Authentication Challenge Protocol, sections 3, 6.1
  and 6.2. https://www.rfc-editor.org/rfc/rfc9470
- RFC 7662, OAuth 2.0 Token Introspection, and RFC 6750, Bearer Token Usage,
  section 3.1. https://www.rfc-editor.org/rfc/rfc7662 https://www.rfc-editor.org/rfc/rfc6750
- RFC 9110, HTTP Semantics, section 15.5.2 (401 and its challenge).
  https://www.rfc-editor.org/rfc/rfc9110

Write-ups:

- Oasis Security, "AuthQuake" (Microsoft Azure MFA bypass), 11 December 2024:
  10 failed attempts per session, unlimited sessions, a code accepted for about 3
  minutes, 50% chance after 24 sessions. Read through the Cloud Security Alliance
  copy. https://cloudsecurityalliance.org/blog/2025/01/28/oasis-security-research-team-discovers-microsoft-azure-mfa-bypass
- Uber, "Security update", September 2022: repeated two-factor approval requests
  until a contractor accepted one. https://www.uber.com/newsroom/security-update

My sources:

- otplib is named in the README as the library people use; nothing imports it.

### 07_jose

Specifications:

- RFC 7515 (JWS) sections 2, 4.1.3, 4.1.11, 5.2 and 10.3; RFC 7516 section 5.2 and 7.1;
  RFC 7517 section 9.2; RFC 7518 sections 3.2, 3.4, 3.6; RFC 7519 sections 2, 4.1.3 to 4.1.7, 7.2, 7.3 and 12.
  https://www.rfc-editor.org/rfc/rfc7515 https://www.rfc-editor.org/rfc/rfc7519
- RFC 8725, JWT Best Current Practices, sections 3.1, 3.2, 3.8 to 3.12;
  draft-ietf-oauth-rfc8725bis-10 section 2.11. https://www.rfc-editor.org/rfc/rfc8725
- RFC 9068 section 4, RFC 6750 section 2.1, RFC 5861 section 4, RFC 4648 section 3.5, RFC 8259 section 4.
- OpenID Connect Core 1.0 section 10.1.1 and Discovery 1.0 section 3. https://openid.net/specs/
- NIST FIPS 186-5 section 6.4.2. https://csrc.nist.gov/pubs/fips/186-5/final
- jose 6.3.1 type declarations (createRemoteJWKSet, jwtVerify options), https://github.com/panva/jose

Advisories and write-ups:

- CVE-2015-9235 (jsonwebtoken), CVE-2016-5431 (PHP JOSE), CVE-2017-11424 and CVE-2022-29217 (PyJWT),
  CVE-2023-48223 (fast-jwt), CVE-2018-0114 (node-jose), CVE-2022-21449 (Java ECDSA).
- Tim McLean, "Critical vulnerabilities in JSON Web Token libraries", 2015.
- Neil Madden, "Psychic signatures in Java", 2022.
- Discord developer documentation, Reference, Snowflakes; Wikipedia, "Payment card number" (issuer prefixes and lengths).
- My compliance work and attack vectors for the mistake classes in exercises 04 to 18 and 21 to 25.

### 08_oauth

Specifications:

- RFC 6749, The OAuth 2.0 Authorization Framework, sections 2.3.1, 4.1.1 to 4.1.3, 4.1.2.1, 5.2, 6, 10.12, 10.16. https://www.rfc-editor.org/rfc/rfc6749
- RFC 9700, Best Current Practice for OAuth 2.0 Security (BCP 240), sections 2.1.1, 2.1.2, 2.3, 2.4, 4.1.1 to 4.1.3, 4.4, 4.5, 4.7.1, 4.8, 4.10.2, 4.11.1, 4.14.2. https://www.rfc-editor.org/rfc/rfc9700
- RFC 7636, Proof Key for Code Exchange, sections 4.2, 4.3, Appendix B. https://www.rfc-editor.org/rfc/rfc7636
- RFC 9207, Authorization Server Issuer Identification, sections 2.4, 3. https://www.rfc-editor.org/rfc/rfc9207
- RFC 8414, Authorization Server Metadata, section 3.3. https://www.rfc-editor.org/rfc/rfc8414
- RFC 8707, Resource Indicators for OAuth 2.0, sections 2, 3. https://www.rfc-editor.org/rfc/rfc8707
- RFC 8693, Token Exchange, section 5. https://www.rfc-editor.org/rfc/rfc8693
- RFC 7662, Token Introspection, section 2.1. https://www.rfc-editor.org/rfc/rfc7662
- RFC 8628, Device Authorization Grant, sections 3.5, 5.1, 6.1. https://www.rfc-editor.org/rfc/rfc8628
- RFC 10017, OAuth 2.0 for Browser-Based Applications (BCP 212), sections 6.1, 6.1.3.2, 6.3.4.1.
- draft-ietf-oauth-v2-1-18, The OAuth 2.1 Authorization Framework, section 10 and the PKCE and redirect URI changes. https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/
- RFC 6265bis draft -22, cookies, for the `__Host-` prefix and SameSite as modelled by kit/browser.
- OpenID Connect Discovery 1.0, section 4.3.

Libraries:

- openid-client 6.9.1 by Filip Skokan: `discovery`, `authorizationCodeGrant`, `customFetch`, read in source for the 21_real_openid_client capstone.

### 09_openid_connect

Specifications:

- OpenID Connect Core 1.0 incorporating errata set 2, sections 2, 3.1.3.6, 3.1.3.7, 3.1.3.8, 3.3.2.11, 5.7, Appendix A.3 and A.4. https://openid.net/specs/openid-connect-core-1_0.html
- OpenID Connect Back-Channel Logout 1.0, sections 2.4, 2.6, 2.7, 2.8, 4.1. https://openid.net/specs/openid-connect-backchannel-1_0.html
- OpenID Connect Discovery 1.0, section 4.3. https://openid.net/specs/openid-connect-discovery-1_0.html
- RFC 9068, JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens, sections 2.1, 4. https://www.rfc-editor.org/rfc/rfc9068
- RFC 9700, Best Current Practice for OAuth 2.0 Security (BCP 240), sections 4.5, 4.5.3.2, 4.6.1. https://www.rfc-editor.org/rfc/rfc9700
- RFC 8725, JSON Web Token Best Current Practices, section 3.1. https://www.rfc-editor.org/rfc/rfc8725
- RFC 6749, section 10.12, and RFC 6265bis draft -22 for the cookie rules used in the mixed exercise.

Write-ups:

- Omer Cohen, "nOAuth: How Microsoft OAuth Misconfiguration Can Lead to Full Account Takeover", Descope, 20 June 2023. https://www.descope.com/blog/post/noauth

Libraries:

- openid-client 6.9.1 by Filip Skokan: `discovery`, `authorizationCodeGrant`, `customFetch`, `idTokenExpected` and `enableNonRepudiationChecks`, read in source and run offline for the 08_real_openid_client capstone. oauth4webapi 3.8.9 under it supplies the ID token claim checks.

### 10_sender_constraint

Specifications:

- RFC 9449, OAuth 2.0 Demonstrating Proof of Possession (DPoP), sections
  4.2, 4.3, 6, 6.1, 7, 7.1, 7.2, 9, 11.1, 11.2, 11.3. Figure 4 and figures
  13 and 14 (key, token, proof and `ath`) are used as test vectors.
  https://www.rfc-editor.org/rfc/rfc9449
- RFC 7638, JSON Web Key (JWK) Thumbprint, sections 3.1 (test vector), 3.2,
  3.3. https://www.rfc-editor.org/rfc/rfc7638
- RFC 8037, CFRG curves in JOSE, appendix A.3 (Ed25519 thumbprint vector).
  https://www.rfc-editor.org/rfc/rfc8037
- RFC 8705, OAuth 2.0 Mutual-TLS Client Authentication and
  Certificate-Bound Access Tokens, sections 3, 3.1, 6.2, 6.5.
  https://www.rfc-editor.org/rfc/rfc8705
- RFC 7800, Proof-of-Possession Key Semantics for JWTs (`cnf`), section 3.
  https://www.rfc-editor.org/rfc/rfc7800
- RFC 3986, URI Generic Syntax, sections 6.2.2 and 6.2.3.
  https://www.rfc-editor.org/rfc/rfc3986
- RFC 6750, Bearer Token Usage, sections 1.2 and 3.1.
  https://www.rfc-editor.org/rfc/rfc6750
- RFC 9068, JWT Profile for OAuth 2.0 Access Tokens (`at+jwt`), section 4.
  https://www.rfc-editor.org/rfc/rfc9068
- RFC 9110, HTTP Semantics, sections 9.1 (method is case-sensitive) and 11.1 (scheme names).
  https://www.rfc-editor.org/rfc/rfc9110

Libraries:

- oauth4webapi 3.8.9 by Filip Skokan, `validateJwtAccessToken`, read in
  source for the `real_oauth4webapi` capstone.
- Redis documentation, "Key eviction" (`maxmemory-policy`, `noeviction`),
  for exercise 15. https://redis.io/docs/latest/develop/reference/eviction/

My sources:

- Antlion, my DPoP library: the chapter is built from its list of what
  people get wrong about DPoP, its common-mistake table (binding, key,
  header, request, time, replay, nonce, order and error rows), its attack
  corpus, its deployment guide (replay store sizing, twenty processes with
  twenty memory stores, Redis `noeviction`, nonce rotation) and its notes
  on what oauth4webapi leaves to the caller. Credited as a source; nothing
  in the chapter imports it.

### 11_webauthn

Specifications:

- Web Authentication: An API for accessing Public Key Credentials, Level 3
  (W3C Recommendation, 25 August 2026), sections 2.4, 5.4.7, 5.8.1, 5.8.5,
  6.1, 6.1.1, 6.1.3, 6.5.1, 6.5.5, 7.1, 7.2, 8.2, 8.7, 13.4.3, 13.4.9,
  14.4.1, 15.1, and the test vectors of section 16 (used by `kit/vectors/webauthn3.ts`).
  https://www.w3.org/TR/webauthn-3/
- FIDO Client to Authenticator Protocol (CTAP) 2.2, section 8, the CTAP2
  canonical CBOR encoding form. https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html
- RFC 8949, Concise Binary Object Representation (CBOR), sections 3, 3.1,
  3.2, 3.3 and appendix A. https://www.rfc-editor.org/rfc/rfc8949
- RFC 9052, CBOR Object Signing and Encryption (COSE): Structures and
  Process, section 7. https://www.rfc-editor.org/rfc/rfc9052
- RFC 9053, COSE: Initial Algorithms, sections 2.1, 2.2, 7.1, 7.2.
  https://www.rfc-editor.org/rfc/rfc9053
- RFC 3279, section 2.2.3, Ecdsa-Sig-Value. https://www.rfc-editor.org/rfc/rfc3279
- NIST SP 800-63B-4, section 5.1.1, cookies used for session maintenance.
  https://pages.nist.gov/800-63-4/sp800-63b/session/

Libraries:

- @simplewebauthn/server 14.2.0 by Matthew Miller, read in source
  (`verifyAuthenticationResponse`, `matchExpectedOrigin`, `parseBackupFlags`)
  for the `real_simplewebauthn` capstone.

### 12_authorization

Specifications and papers:

- OWASP API Security Top 10 2023, API1:2023 Broken Object Level Authorization, API3:2023 Broken Object Property Level Authorization, API5:2023 Broken Function Level Authorization. https://owasp.org/API-Security/editions/2023/en/0x00-header/
- NIST SP 800-162, Guide to Attribute Based Access Control (ABAC) Definition and Considerations, sections 2, 2.2 and 3.1.3.5. https://doi.org/10.6028/NIST.SP.800-162
- Cedar documentation, Authorization (default deny, forbid overrides permit, skip on error). https://docs.cedarpolicy.com/auth/authorization.html
- Pang et al., "Zanzibar: Google's Consistent, Global Authorization System", USENIX ATC 2019, sections 2.1 and 2.3.1.
- Norm Hardy, "The Confused Deputy (or why capabilities might have been invented)", ACM Operating Systems Review 22(4), 1988.
- Birgisson et al., "Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud", NDSS 2014, section II.A.

Libraries:

- @cedar-policy/cedar-wasm 4.15.0 (Cedar Policy project, Amazon): `isAuthorized` from the `nodejs` entry point, read in its type declarations for the 11_real_cedar capstone.

### 13_account_lifecycle

Specifications and guidance:

- OWASP Forgot Password Cheat Sheet: single use and expiry, the Host header, consistent responses, security questions. https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
- OWASP ASVS 5.0, requirements 6.4.2 (no secret questions) and 7.4.3 (terminate other sessions after a password change). https://github.com/OWASP/ASVS
- NIST SP 800-63B-4, sections 3.1.1.2 (password length, knowledge-based authentication) and 4.2.1 (classes of account recovery). https://pages.nist.gov/800-63-4/sp800-63b/
- RFC 9110, HTTP Semantics, section 9.2.1 (safe methods). https://www.rfc-editor.org/rfc/rfc9110.html#name-safe-methods
- Supabase documentation, auth email templates, "Email prefetching". https://supabase.com/docs/guides/auth/auth-email-templates

Vulnerabilities and write-ups:

- GitLab CVE-2023-7028, critical security release 16.7.2 (2024-01-11): password reset emails delivered to an unverified address. https://docs.gitlab.com/releases/patches/patch-release-gitlab-16-7-2-released/
- John Gracey, "Hacking GitHub with Unicode's dotless 'i'" (2019): reset mail sent to the typed address after a case-mapping collision. https://eng.getwisdom.io/hacking-github-with-unicode-dotless-i/
- Sudhodanan and Paverd, "Pre-hijacked accounts: an empirical study of security failures in user account creation on the web", USENIX Security 2022, sections 4.1, 4.2, 6.2.1 and 6.2.2. https://arxiv.org/abs/2205.10174

### 14_pki_and_transport

Specifications and write-ups:

- RFC 9525, Service Identity in TLS, sections 1.3, 2, 6.3, 7.1. https://www.rfc-editor.org/rfc/rfc9525
- RFC 5280, Internet X.509 PKI Certificate and CRL Profile, sections 4.1.2.5, 4.2.1.12, 5, 6.1.3, 6.1.4. https://www.rfc-editor.org/rfc/rfc5280
- CA/Browser Forum, Baseline Requirements for the Issuance and Management of Publicly-Trusted TLS Server Certificates, version 2.3.2, sections 1.6.1, 4.9.1.1, 7.1.2.7.10, 7.1.2.11.2. https://github.com/cabforum/servercert
- Let's Encrypt, the 2025-08-06 announcement that its OCSP service was turned off. https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life
- RFC 9162, Certificate Transparency Version 2.0, sections 2.1.1, 2.1.3.1, 2.1.3.2, 2.1.5, 11.3. https://www.rfc-editor.org/rfc/rfc9162
- RFC 8555, Automatic Certificate Management Environment (ACME), sections 8.1, 8.3, 10.2. https://www.rfc-editor.org/rfc/rfc8555
- RFC 7638, JSON Web Key (JWK) Thumbprint, sections 3.1, 3.2 (the section 3.1 key and thumbprint are copied into the 09 test). https://www.rfc-editor.org/rfc/rfc7638
- SPIFFE, The SPIFFE Identity and Verifiable Identity Document (SPIFFE-ID), sections 2, 2.1, 2.2, 2.4. https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md
- SPIFFE, The X.509 SPIFFE Verifiable Identity Document (X509-SVID), sections 2, 3.1, 4.4, 5.2. https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md
- SPIFFE, The SPIFFE Trust Domain and Bundle, section 3. https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md
- CVE-2009-2408 (null-prefix Common Name), CVE-2002-0862 (CryptoAPI basicConstraints), CVE-2011-0228 (iOS basicConstraints), CVE-2021-44532 and CVE-2021-44533 (Node.js SAN and subject string injection). https://www.cve.org/

Libraries:

- Node.js 26.15.0 `node:crypto` X509Certificate and `node:tls` checkServerIdentity, behaviour probed on this machine against the fixtures (OpenSSL 4.1.1). Certificates are generated by `tools/fixtures.sh` with OpenSSL 4.1.1.

### 15_federation_and_enterprise

Specifications and write-ups:

- OASIS, SAML 2.0 Core, sections 2.5.1.2, 2.5.1.4, 5.4.2. https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
- OASIS, SAML 2.0 Profiles, sections 4.1.4.3, 4.1.4.5, 4.1.5. https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
- Somorovsky, Mayer, Schwenk, Kampmann, Jensen, "On Breaking SAML: Be Whoever You Want to Be", USENIX Security 2012.
- GHSA-jw9c-mfg7-9rx2 (CVE-2024-45409, ruby-saml). https://github.com/advisories/GHSA-jw9c-mfg7-9rx2
- GitHub Security Lab, "Sign in as anyone: bypassing SAML SSO authentication with parser differentials" (CVE-2025-25291, CVE-2025-25292). https://github.blog/security/sign-in-as-anyone-bypassing-saml-sso-authentication-with-parser-differentials/
- RFC 4120, The Kerberos Network Authentication Service (V5), sections 1.1, 3.2.3, 5.3, 7.5.1. https://www.rfc-editor.org/rfc/rfc4120
- Microsoft, AD Forest Recovery, Reset the krbtgt password. https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/ad-forest-recovery-resetting-the-krbtgt-password
- MITRE ATT&CK T1558.001 (Golden Ticket) and T1557.001 (LLMNR/NBT-NS poisoning and SMB relay). https://attack.mitre.org/techniques/T1558/001/
- Microsoft, MS-NLMP, section 2.2.2.1 (AV_PAIR, MsvAvTargetName). https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/
- RFC 4513, LDAP Authentication Methods and Security Mechanisms, sections 5.1.1, 5.1.2, 6.3.1. https://www.rfc-editor.org/rfc/rfc4513
- RFC 2865 section 3 and RFC 2869 section 5.14 (RADIUS, Message-Authenticator). https://www.rfc-editor.org/rfc/rfc2869
- draft-ietf-radext-deprecating-radius-10, section 4.6. https://datatracker.ietf.org/doc/draft-ietf-radext-deprecating-radius/
- Goldberg, Haller, Heninger, Milano, Shumow, Stevens, Suhl, "RADIUS/UDP Considered Harmful", USENIX Security 2024 (Blast-RADIUS, CVE-2024-3596).
- RFC 7643 section 2.1 and RFC 7644 sections 3.5.2.1 to 3.5.2.3 (SCIM). https://www.rfc-editor.org/rfc/rfc7644
- draft-miller-ssh-cert-06, section 2.1. https://datatracker.ietf.org/doc/draft-miller-ssh-cert/
- OpenSSH 10.3 release notes, and the removed PROTOCOL.certkeys (openssh-portable, commit 928f8dcc1b). https://www.openssh.com/releasenotes.html
- CVE-2024-7594 (HashiCorp Vault SSH secrets engine). https://www.cve.org/CVERecord?id=CVE-2024-7594
- OpenID Connect Core 1.0 section 5.7 and RFC 6265bis section 4.1.3, used in the mixed exercise.

Libraries: node:crypto (AES-256-GCM, MD5, HMAC) only.

### 16_signatures_and_workloads

Specifications:

- RFC 9421, HTTP Message Signatures, sections 2.3, 2.5, 3.2.1, 7.2.1, 7.2.2
  and appendix B (B.1.4, B.1.5, B.2.5, B.2.6 are copied verbatim into
  `exercises/16_signatures_and_workloads/01_signature_base/rfc9421_vectors.ts`).
  https://www.rfc-editor.org/rfc/rfc9421
- RFC 9530, Digest Fields, sections 2, 5 and 6.1 to 6.3.
  https://www.rfc-editor.org/rfc/rfc9530
- RFC 8417, Security Event Token, sections 2.2 and 2.3.
  https://www.rfc-editor.org/rfc/rfc8417
- RFC 8935, Push-Based SET Delivery Using HTTP, section 2 (content type and
  202 Accepted). https://www.rfc-editor.org/rfc/rfc8935
- OpenID Shared Signals Framework 1.0, sections 3.1 and 4.1.1 to 4.1.8.
  https://openid.net/specs/openid-sharedsignals-framework-1_0.html
- OpenID CAEP 1.0, section 3.1, Session Revoked.
  https://openid.net/specs/openid-caep-1_0.html
- RFC 9901, Selective Disclosure for JWTs, sections 4, 4.1.1, 4.2.1 to
  4.2.5, 4.3, 4.3.1, 7.1 and 7.3, 9.5 and 9.11. The Disclosure and digest
  of section 4.2.3 are used as a check on the helper.
  https://www.rfc-editor.org/rfc/rfc9901
- RFC 7515 (JWS) and RFC 7518 (JWA) section 3.2, behind the ES256 helper and
  the constant-time MAC comparison. https://www.rfc-editor.org/rfc/rfc7518

Vendor documentation:

- AWS IAM User Guide, "AWS Signature Version 4 for API requests" (scope of
  the key) and "Create a signed AWS API request" (the derivation chain).
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html
  https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html
- Amazon Glacier Developer Guide, "Signing Requests", "Example Signature
  Calculation". Example values (canonical request, string to sign, derived
  signature, demonstration keys) are copied into
  `04_sigv4_signing_key/aws_glacier_example.ts` with attribution. The
  documentation is CC BY-SA 4.0 and Copyright 2017 Amazon.com, Inc. or its
  affiliates (LICENSE-SUMMARY in awsdocs/amazon-glacier-developer-guide).
  https://github.com/awsdocs/amazon-glacier-developer-guide
- AWS IAM User Guide, "Create a role for OpenID Connect federation": the
  warning that without a limit on the `sub` condition key, "GitHub Actions
  from organizations or repositories outside of your control are able to
  assume roles".
  https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html
- GitHub Docs, "OpenID Connect reference": claims, example subject claims,
  immutable subject claims. https://docs.github.com/en/actions/reference/security/oidc

Libraries:

- @sd-jwt/core 0.25.1 (OpenWallet Foundation), `verify` and `verifyKb`, read
  in source for the "In real code" line of the chapter README.

### 17_latest

Specifications (each pinned to the revision named):

- draft-ietf-oauth-v2-1-18, The OAuth 2.1 Authorization Framework, sections 1.4, 4.1.1, 5.1, 5.1.1, 7.5.2, 10, 10.1, 10.2. https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/
- draft-ietf-oauth-rfc8725bis-10, JSON Web Token Best Current Practices, sections 3.3, 3.11, 3.13, 3.14, 3.15. https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc8725bis/
- draft-ietf-httpbis-rfc6265bis-22, Cookies: HTTP State Management Mechanism, sections 5.4, 5.7 (step 22), 5.8.3. https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/
- draft-ietf-oauth-client-id-metadata-document-03, OAuth Client ID Metadata Document, sections 3, 4, 4.1, 4.2, 6, 6.2, 10.1, 10.7, 10.11. https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/
- draft-ietf-oauth-transaction-tokens-11, Transaction Tokens, sections 9.1, 9.2, 9.2.3, 12.1, 12.2, 13.2, 13.15. https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/
- RFC 7515, JSON Web Signature, sections 7.1, 7.2. https://www.rfc-editor.org/rfc/rfc7515
- RFC 7516, JSON Web Encryption, section 5.2. https://www.rfc-editor.org/rfc/rfc7516
- RFC 7518, JSON Web Algorithms, section 4.8.1.2. https://www.rfc-editor.org/rfc/rfc7518
- RFC 3986, URI generic syntax, sections 6.2.1 to 6.2.3. https://www.rfc-editor.org/rfc/rfc3986
- RFC 6890, Special-Purpose IP Address Registries. https://www.rfc-editor.org/rfc/rfc6890
- RFC 9110, HTTP Semantics, section 11.1.
- RFC 9700, Best Current Practice for OAuth 2.0 Security (BCP 240), section 2.1.
- OWASP Server-Side Request Forgery Prevention Cheat Sheet. https://cheatsheetseries.owasp.org/

Vulnerabilities and write-ups:

- CVE-2022-39227, python-jwt: a JSON-serialized JWS passes verification while claims are read from the raw string.
- CVE-2023-51774, json-jwt (Ruby): an encrypted JWT accepted where a signed one is required.
- CVE-2023-52428, Nimbus JOSE+JWT: unbounded PBES2 `p2c` as denial of service.
- CVE-2024-33664, python-jose: decompression of a JWE, the "JWT bomb".
- CVE-2022-40958, Firefox: "Bypassing Secure Context restriction for cookies with __Host and __Secure prefix" (Mozilla MFSA 2022-40). The advisory says "certain special characters" and does not name the nameless-cookie form, which comes from RFC 6265bis step 22.
- Cloud instance metadata services at 169.254.169.254 as the standard SSRF target.

## Libraries

All are dev dependencies. Each is under its own licence.

| Package                                                                | Version | Used in                                  | Licence           |
| ---------------------------------------------------------------------- | ------- | ---------------------------------------- | ----------------- |
| [typescript](https://github.com/microsoft/TypeScript)                  | 7.1.2   | every exercise (type checking)           | Apache-2.0        |
| [@types/node](https://github.com/DefinitelyTyped/DefinitelyTyped)      | 26.6.12 | every exercise                           | MIT               |
| [jose](https://github.com/panva/jose)                                  | 6.3.1   | 07_jose capstone                         | MIT               |
| [openid-client](https://github.com/panva/openid-client)                | 6.9.1   | 08_oauth and 09_openid_connect capstones | MIT               |
| [oauth4webapi](https://github.com/panva/oauth4webapi)                  | 3.8.9   | 10_sender_constraint capstone            | MIT               |
| [@simplewebauthn/server](https://github.com/MasterKale/SimpleWebAuthn) | 14.2.1  | 11_webauthn capstone                     | MIT               |
| [@cedar-policy/cedar-wasm](https://github.com/cedar-policy/cedar)      | 4.16.0  | 12_authorization capstone                | Apache-2.0        |
| [fast-check](https://github.com/dubzzz/fast-check)                     | 5.0.1   | runner and kit tests                     | MIT               |
| [@biomejs/biome](https://github.com/biomejs/biome)                     | 2.6.12  | formatting and linting the repo          | MIT OR Apache-2.0 |
| [lefthook](https://github.com/evilmartians/lefthook)                   | 2.3.3   | git hooks                                | MIT               |
