# 11 WebAuthn: a signature from the user's own device

A password is a secret the server also knows. A passkey is a key pair: the
device keeps the private key, the server keeps the public key, and each
sign-in is a signature over a challenge the server made. That removes the
secret to steal from a database, and it leaves a set of checks that the
signature does not make for you. The signature says a device holding the key
signed some bytes. It does not say that the bytes were made for this ceremony,
on this site, for this account, with the user present, or that a copy of the
credential has not been signing in somewhere else. I wrote each check as its
own exercise, because a verifier can skip any one of them. The
chapter goes through `clientDataJSON` (type, challenge, origin), the
`authenticatorData` flags and RP ID hash, what the signature covers, the COSE
key, the signature counter, the unsigned `userHandle`, and the attestation
choice. It then runs the same attacks against @simplewebauthn/server, and ends
in a registration and sign-in handler that needs several of them. The fake
authenticator in `kit/authenticator.ts` makes the real bytes, and
the library accepts them.

## Exercises

| #   | Exercise                         | Kind   | The hole                                                    |
| --- | -------------------------------- | ------ | ----------------------------------------------------------- |
| 01  | `client_data_type`               | fix    | a registration signature accepted as a sign-in              |
| 02  | `challenge_matches`              | fix    | the challenge never compared with the one issued            |
| 03  | `challenge_single_use`           | fix    | a captured assertion replayed                               |
| 04  | `origin_checked`                 | fix    | an assertion collected on a look-alike origin               |
| 05  | `origin_exact`                   | fix    | `https://example.com.attacker.invalid` passes a prefix test |
| 06  | `rp_id_hash`                     | fix    | authenticator data scoped to another RP ID                  |
| 07  | `user_verification`              | fix    | a stolen security key used without its PIN                  |
| 08  | `backup_eligibility`             | fix    | BE changing after registration, BS without BE               |
| 09  | `signed_bytes`                   | fix    | the hash taken over re-serialised JSON                      |
| 10  | `cose_key_checks`                | fix    | an ES256 key that names another curve or key type           |
| 11  | `sign_count`                     | fix    | synced passkeys (always 0) flagged as clones                |
| 12  | `forge_user_handle`              | forge  | an unsigned `userHandle` names the victim                   |
| 13  | `user_handle_owner`              | fix    | the credential's owner never compared with the `userHandle` |
| 14  | `attestation_none`               | choose | direct attestation asked for when nothing uses it           |
| 15  | `real_simplewebauthn`            | fix    | what the library leaves to the caller                       |
| 16  | `mixed_registration_and_sign_in` | fix    | origin, `userHandle` owner and cookie in one relying party  |

## Specs

Status from [guides/spec-status.md](../../guides/spec-status.md). I read the
text of each on 2026-12-15.

- Web Authentication Level 3, sections 2.4, 5.4.7, 5.8.1, 5.8.5, 6.1, 6.1.1,
  6.1.3, 6.5.1, 6.5.5, 7.1, 7.2, 8.2, 8.7, 13.4.3, 13.4.9, 14.4.1, 15.1 and
  the test vectors of section 16: W3C Recommendation, 25 August 2026.
- CTAP 2.2, section 8 (the CTAP2 canonical CBOR encoding form that the kit
  decoder enforces): FIDO Alliance Proposed Standard, July 2025. Version 2.3
  is a Review Draft with the same text.
- RFC 8949, CBOR: Internet Standard (STD 94).
- RFC 9052, COSE structures, section 7: Internet Standard (STD 96).
- RFC 9053, COSE algorithms, sections 2.1, 2.2, 7.1 and 7.2: Informational.
- RFC 3279, section 2.2.3 (the DER form of an ECDSA signature): Proposed
  Standard.
- NIST SP 800-63B-4, section 5.1.1 (session cookies): final, July 2025.

## In real code

@simplewebauthn/server checks the `clientDataJSON` type, challenge and
origin, the RP ID hash, UP and UV, the BE and BS rules, the signature and the
counter. It leaves to the caller which credential and which user a response
belongs to, the `userHandle`, using a challenge once, and a change of backup
eligibility. With `advancedFIDOConfig` it also skips the UP check, which
exercise 15 shows.
