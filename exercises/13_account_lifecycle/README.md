# 13 Account lifecycle

Login gets the attention, but the paths around it decide who owns an account: the reset mail, the sign-in link, the merge with an identity provider, the password change and the recovery questions. Every one of them is a second way to log in, and each can be attacked on its own. I wrote this chapter from reports of real accounts taken over this way. A reset link built from the Host header went to an attacker. GitLab mailed reset links to every address in a list (CVE-2023-7028). GitHub mailed a reset to an address that only looked like the owner's once it was upper-cased. A mail scanner opened a sign-in link before the user could. An attacker registered a victim's address first and kept the password after the victim arrived through an identity provider. Each exercise takes one of these and breaks it in one place, and the last one puts the forgot-password flow together with two rules from chapter 03.

Specs (status as of 2026-12):

- OWASP Forgot Password Cheat Sheet: living document
- OWASP ASVS 5.0, V6 Authentication and V7 Session Management: released May 2025
- NIST SP 800-63B-4, sections 3.1.1.2 and 4.2: Final, July 2025
- RFC 9110, HTTP Semantics, section 9.2.1 (safe methods): RFC, stable
- GitLab critical security release 16.7.2 (CVE-2023-7028): advisory, January 2024
- Sudhodanan and Paverd, "Pre-hijacked accounts", USENIX Security 2022: paper

Exercises:

| Exercise                   | Kind  | Idea                                                       |
| -------------------------- | ----- | ---------------------------------------------------------- |
| 01_reset_token             | fix   | a reset token is hashed at rest, expires and works once    |
| 02_reset_link_origin       | fix   | the reset link uses the configured origin                  |
| 03_one_email               | fix   | a form with two email values is refused                    |
| 04_unicode_case_collision  | fix   | the reset mail goes to the stored address                  |
| 05_magic_link_confirm      | fix   | a GET shows a confirm page and a POST signs in             |
| 06_verify_before_merge     | fix   | an IdP sign-in removes a password set before verification  |
| 07_password_change_revokes | fix   | a password change ends the other sessions                  |
| 08_no_security_questions   | fix   | a security answer is not a way to recover                  |
| 09_mixed_forgot_password   | mixed | enumeration and the 15 character minimum in one reset flow |

In real code: use the reset and confirmation flows your framework ships. Django has password reset views, and Devise has the recoverable and confirmable modules. Auth.js has no password reset, so there you write it. These still leave to you the configured origin in the link (Django uses the request's Host header when the sites framework is not installed), one email value, the address the mail goes to, the confirm step behind a sign-in link and the merge rule for an identity provider. Django ends other sessions itself when the password changes. I have not confirmed that for Devise or Rails, so check it before you rely on it.
