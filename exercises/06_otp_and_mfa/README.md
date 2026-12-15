# 06 One-time passwords and multi-factor

A six-digit code has a million values, lives for a minute or so and is typed by a person, so the rules around it matter more than the algorithm. I build HOTP and TOTP against the RFC test vectors, then go through the holes that show up in practice: a window of accepted codes wide enough to guess in (Microsoft's sign-in in 2024), a code that works twice, a failure counter that a new login session resets, recovery codes that survive use, and push approvals that a tired contractor taps (Uber, 2022). The last two exercises move to the resource server, which asks for a recent sign-in with `auth_time` and `acr` instead of trusting a token that was only renewed, and to a sign-in that joins passwords from chapters 02 and 03 with a TOTP code and recovery codes.

## Specs

| Spec                                                                    | Status                                    |
| ----------------------------------------------------------------------- | ----------------------------------------- |
| RFC 4226, HOTP (sections 5.3 and 7.3, Appendix D)                       | Informational, December 2005              |
| RFC 6238, TOTP (sections 4.2 and 5.2, Appendix B, Errata ID 2866)       | Informational, May 2011                   |
| NIST SP 800-63B-4 (sections 3.1.2.2, 3.1.3, 3.1.4.2, 3.2.2 and 4.2.1.1) | Final, July 2025                          |
| RFC 9470, step-up authentication challenge (sections 3, 6.1 and 6.2)    | Proposed Standard, September 2023         |
| RFC 7662 and RFC 6750, token introspection and the Bearer challenge     | Proposed Standard                         |
| Oasis Security, "AuthQuake" write-up, December 2024                     | vendor report, Microsoft fixed 2024-10-09 |
| Uber, "Security update", September 2022                                 | company statement                         |

The test data in exercises 01 and 02 is copied from the RFC appendices. RFC 6238 Appendix B gives one 20-byte secret for every mode; Errata ID 2866 (verified) says SHA-256 uses a 32-byte secret and SHA-512 a 64-byte one, and the vector file uses those. The limit of 10 failures in exercises 05 and 09 is my own number: NIST sets only the ceiling of 100.

## In real code

Use `otplib` for the algorithm. I read version 13.6.0: `verify` checks only the current period unless you pass `epochTolerance`, and it returns the matched `timeStep`. Its `afterTimeStep` option rejects any step at or before the one you give it, so you store the last accepted step and pass it back. Everything else is yours: the failure count across sessions, recovery codes, push approval with number matching and the step-up check at the resource server.
