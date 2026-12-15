# 17 Latest

These rules come from drafts that are still moving, or that are approved and waiting for an RFC number. Each closes a hole that a published RFC left open or only hinted at: tokens in URLs, a `typ` of `JWT` standing in for a media type, a JSON-serialized JWS that a library verifies and an application parses differently, a cookie named `__SeCuRe-sid`, a client identifier that is a URL the server will fetch, a Transaction Token replayed into the wrong Trust Domain. Each exercise is pinned to the revision it was written against, and quotes and section numbers come from that revision only. A new revision can move a section or change a rule, so a pinned exercise teaches what the draft said on the day it was written and says so. When a document is published, its exercises move to the chapter named below and this chapter is emptied. See [guides/latest.md](../../guides/latest.md).

Specs (status as of 2026-12-15, read from the IETF datatracker):

- draft-ietf-oauth-v2-1-18, The OAuth 2.1 Authorization Framework: Internet-Draft, working group document
- draft-ietf-oauth-rfc8725bis-10, JSON Web Token Best Current Practices: approved, in the RFC Editor queue, will obsolete RFC 8725
- draft-ietf-httpbis-rfc6265bis-22, Cookies: approved, in the RFC Editor queue, will obsolete RFC 6265
- draft-ietf-oauth-client-id-metadata-document-03, OAuth Client ID Metadata Document: Internet-Draft, working group document
- draft-ietf-oauth-transaction-tokens-11, Transaction Tokens: Internet-Draft, working group consensus, waiting for write-up

None has an RFC number yet.

Exercises:

| Exercise                      | Kind   | Pinned to                            | Idea                                                   | Moves to                    |
| ----------------------------- | ------ | ------------------------------------ | ------------------------------------------------------ | --------------------------- |
| 01_oauth21_differences        | choose | oauth-v2-1-18                        | the rules OAuth 2.1 changed from RFC 6749              | 08_oauth                    |
| 02_bearer_header_only         | fix    | oauth-v2-1-18                        | a token comes from the header or body, never the URL   | 08_oauth                    |
| 03_typ_media_type             | fix    | rfc8725bis-10                        | `typ` is a media type, compared as one                 | 07_jose                     |
| 04_compact_serialization_only | fix    | rfc8725bis-10                        | refuse anything but the compact alphabet               | 07_jose                     |
| 05_signed_not_encrypted       | fix    | rfc8725bis-10                        | a JWE that decrypts proves nothing about its sender    | 07_jose                     |
| 06_pbes2_count_limit          | fix    | rfc8725bis-10                        | bound `p2c` before running PBKDF2                      | 07_jose                     |
| 07_decompression_limit        | fix    | rfc8725bis-10                        | cap what `zip: DEF` may inflate to                     | 07_jose                     |
| 08_samesite_default           | fix    | rfc6265bis-22                        | no SameSite means "Default", which acts like Lax       | 05_sessions_and_browsers    |
| 09_prefix_any_case            | fix    | rfc6265bis-22                        | cookie name prefixes match in any letter case          | 05_sessions_and_browsers    |
| 10_nameless_cookie            | fix    | rfc6265bis-22                        | a nameless cookie cannot pose as a `__Host-` cookie    | 05_sessions_and_browsers    |
| 11_client_id_url              | fix    | client-id-metadata-document-03       | check the Client Identifier URL as sent                | 08_oauth                    |
| 12_metadata_ssrf              | fix    | client-id-metadata-document-03       | check resolved addresses, no redirects, 5 KB cap       | 08_oauth                    |
| 13_metadata_client_id_match   | fix    | client-id-metadata-document-03       | the document's `client_id` equals the URL it came from | 08_oauth                    |
| 14_metadata_cache_bounds      | fix    | client-id-metadata-document-03       | clamp the cache lifetime, never cache errors           | 08_oauth                    |
| 15_txn_token_trust_domain     | fix    | transaction-tokens-11                | `aud` must be this workload's Trust Domain             | 16_signatures_and_workloads |
| 16_txn_token_replay           | fix    | transaction-tokens-11                | remember `txn` until `exp`, decline a repeat           | 16_signatures_and_workloads |
| 17_txn_token_replacement      | fix    | transaction-tokens-11                | a replacement narrows, never widens                    | 16_signatures_and_workloads |
| 18_mixed_call_chain           | mixed  | all of the above, and 03, 04, 15, 16 | a downstream workload, every check in order            | deleted at rotation         |

The Txn-Token exercises share a signer and a claim set in `fixtures/txn_token.ts`.

In real code: use jose (or your platform's JWT library) for signatures, and a maintained OAuth client such as openid-client or oauth4webapi. They do not yet know these drafts. They still leave to the caller the `typ` check for the token type you expect, a size limit on what a JWE may inflate to, the SSRF defence around any URL the server fetches, the per-workload record of `txn` values, and everything a draft says that is not yet in a release.
