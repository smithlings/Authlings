# 03 password policy

Some of the password rules people meet go against NIST SP 800-63B-4: one symbol and a change every 90 days are forbidden, and an eight-character minimum is only allowed when the password is one factor of MFA (15 when it is used alone). What stops attackers is length, a blocklist, a check against breaches, answers that do not say which accounts exist, and throttling that slows guesses without letting anyone lock a victim out. This chapter asks one question of each rule: which attack does it stop? You write the policy as typed values, count length in code points, compare whole passwords against a blocklist, ask a breach service without handing it the password, make signup and login say the same thing for every email, then slow guessing per account and per address. The last exercise puts the rules into one register and login flow over the Argon2id record of chapter 02.

## Specs

| Spec                                                     | Status                               |
| -------------------------------------------------------- | ------------------------------------ |
| NIST SP 800-63B-4, sections 3.1.1.2 and 3.2.2            | final, July 2025                     |
| Have I Been Pwned API v3, Pwned Passwords range endpoint | living service docs, read 2026-12-15 |
| OWASP Authentication Cheat Sheet                         | living document, read 2026-12-15     |
| OWASP Credential Stuffing Prevention Cheat Sheet         | living document, read 2026-12-15     |
| CWE-204, observable response discrepancy                 | maintained catalogue                 |

The address limit in exercises 07 and 08 (20 failures in 15 minutes) is a number I chose. NIST sets only the per-account ceiling of 100 and says agencies may impose lower limits.

## In real code

Use a maintained library for the pieces that exist (zxcvbn for strength hints, the Pwned Passwords range API through its own client, a rate limiter such as `rate-limiter-flexible`). They count and compare, and still leave to you the code point count, the whole-password blocklist, the same answer and the same hash for unknown emails, and the choice to slow down instead of lock out.
