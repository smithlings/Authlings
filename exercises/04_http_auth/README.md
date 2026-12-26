# 04 HTTP authentication: challenges, headers and codes

A request to an API carries a credential in a header, and the server
and the layers in front of it must read that header the same way. The rules
live in a few short RFCs: 401 carries a challenge and 403 does not, a Basic
password splits at the first colon only, a Bearer value follows one grammar
over the whole string, and a second `Authorization` line is refused instead
of chosen from. A parser that is lenient in one layer and strict in the next
lets an attacker show each layer a different token, and an error message that
says too much hands over a guess oracle. The chapter walks these rules from
the status codes up to a protected API, with Basic and Digest on the way to
show why a stored hash or a cleartext channel decides what a stolen byte is
worth.

## Exercises

| #   | Exercise                    | Kind  | The hole                                                     |
| --- | --------------------------- | ----- | ------------------------------------------------------------ |
| 01  | `unauthorized_or_forbidden` | fix   | 403 for a client that never logged in, with no challenge     |
| 02  | `basic_first_colon`         | fix   | a password cut at its second colon                           |
| 03  | `forge_sniff_basic`         | forge | a Basic header read off the wire                             |
| 04  | `basic_only_over_https`     | fix   | a Basic challenge on plain HTTP                              |
| 05  | `strict_bearer`             | fix   | "Bearer a b" read as `a` by one layer and `b` by another     |
| 06  | `duplicate_authorization`   | fix   | two `Authorization` lines joined and cut at the comma        |
| 07  | `no_query_tokens`           | fix   | `?access_token=` accepted, so tokens land in logs            |
| 08  | `bearer_error_codes`        | fix   | an error code sent when no credentials were sent             |
| 09  | `forge_digest_ha1`          | forge | a stolen Digest password file used as the password           |
| 10  | `error_hygiene`             | fix   | refusal reasons and the token echoed back (CWE-204, CWE-209) |
| 11  | `mixed_protected_api`       | fix   | duplicates, query tokens and scope errors in one API         |

## Specs

Status read from rfc-editor.org on 2026-12-14 and 2026-12-15.

- RFC 9110, HTTP Semantics (STD 97, June 2022), sections 5.3, 11.1, 11.4,
  11.6.1, 11.6.2, 15.5.2 and 17.16.1: Internet Standard.
- RFC 7617, The Basic HTTP Authentication Scheme, sections 2 and 4: Proposed
  Standard.
- RFC 7616, HTTP Digest Access Authentication, sections 3.4.1, 3.9.1 and
  5.2: Proposed Standard.
- RFC 6750, OAuth 2.0 Bearer Token Usage, sections 2.1, 3, 3.1 and 5.3:
  Proposed Standard.
- RFC 9700, Best Current Practice for OAuth 2.0 Security (BCP 240), section
  4.3.2: RFC, January 2025.
- CWE-204 (observable response discrepancy), CWE-209 (error message with
  sensitive information) and CWE-532 (sensitive information in a log file):
  MITRE CWE 4.x entries.

## In real code

Production code uses `oauth4webapi` (or the framework's own auth middleware)
to read the header: `validateJwtAccessToken` reads one `authorization`
header, lowercases the scheme and refuses any value that does not split on
spaces into two parts. It still leaves to the caller the status code and the
`WWW-Authenticate` challenge (including "no error when no credentials were
sent"), ignoring query-string tokens, the scope check and the uniform
refusal.
