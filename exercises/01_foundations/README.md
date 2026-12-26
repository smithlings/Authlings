# 01 Foundations: bytes, keys and comparisons

Before any protocol, the bytes. A token is base64url of bytes, a claims set
is UTF-8 of JSON, a session ID is randomness, and a MAC is computed and
compared in a way that leaks nothing. Each has one strict form. Any lenient
form gives an attacker a second spelling, a guess or a forgery. The
chapter starts with `state`, which RFC 6749 marks RECOMMENDED, a word RFC
2119 defines as SHOULD. It then walks the byte layers
(base64url, UTF-8, JSON members), the randomness and comparisons that guard
secrets, and HMAC and HKDF from the standard up, and ends with a signed
download link that needs all of it.

## Exercises

| #   | Exercise                     | Kind   | The hole                                               |
| --- | ---------------------------- | ------ | ------------------------------------------------------ |
| 01  | `recommended_is_should`      | fix    | RECOMMENDED read as "may"; `state` skipped, login CSRF |
| 02  | `base64url_alphabet`         | fix    | standard base64 in a URL                               |
| 03  | `strict_base64url`           | fix    | a second spelling of the same bytes                    |
| 04  | `strict_utf8`                | fix    | malformed bytes and a BOM decoded silently             |
| 05  | `duplicate_json_members`     | fix    | two `roles` members, last one wins (CVE-2017-12635)    |
| 06  | `proto_members`              | fix    | `__proto__` in parsed claims (CVE-2019-10744 class)    |
| 07  | `forge_predict_session_id`   | forge  | session IDs from a small-state generator               |
| 08  | `csprng_session_ids`         | fix    | `Math.random` IDs, under 128 bits                      |
| 09  | `forge_timing_compare`       | forge  | a MAC recovered byte by byte (CVE-2009-3875)           |
| 10  | `timing_safe_equal`          | fix    | `===` on secrets, and the length leak                  |
| 11  | `hmac_by_hand`               | vector | long keys truncated instead of hashed                  |
| 12  | `forge_length_extension`     | forge  | `sha256(secret + message)` extended without the secret |
| 13  | `hmac_stops_extension`       | fix    | HMAC instead of a prefix hash                          |
| 14  | `hkdf_key_separation`        | fix    | one key for two purposes                               |
| 15  | `precis_usernames`           | fix    | NFKC folding after lowercase (Spotify, 2013)           |
| 16  | `mixed_signed_download_link` | fix    | a signed link with no expiry and lenient parsing       |

## Specs

Status from [guides/spec-status.md](../../guides/spec-status.md). The RFC
text was read on 2026-12-14.

- RFC 2119 and RFC 8174 (BCP 14), key words: RFC, stable.
- RFC 6749, OAuth 2.0, sections 4.1.1, 10.10, 10.12: RFC, stable.
- RFC 4648, base encodings, sections 3.5 and 5: RFC, stable.
- RFC 7515 (JWS) section 2, RFC 7518 (JWA) section 3.2, RFC 7519 (JWT)
  section 4, RFC 8725 (JWT best current practices) section 3.7: RFC, stable.
- RFC 3629, UTF-8, section 3: RFC, stable.
- RFC 8259, JSON, sections 4 and 8.1: RFC, stable.
- RFC 4086, randomness requirements, section 6.1.3: RFC, stable.
- RFC 2104, HMAC, sections 2 and 3: RFC, stable.
- RFC 4231, HMAC-SHA-2 test vectors, section 4, and RFC 5869, HKDF, section 3.2
  and appendix A: RFC, stable; vectors copied into `kit/vectors/`.
- RFC 8264 (PRECIS) sections 7 and 9.17, RFC 8265 section 3.3: RFC, stable.
- FIPS 180-4, Secure Hash Standard, section 5.1.1: final.

## In real code

Production code uses `node:crypto` (`createHmac`, `timingSafeEqual`,
`randomBytes`, `hkdfSync`) and a library such as `jose` for tokens. They
still leave the caller to refuse a second spelling of an encoding, to
reject duplicate JSON members, to give each key its own `info`, to fold
usernames safely and to enforce expiry.
