# 02 password storage

Passwords leak, and the rules in this chapter came after leaks. A fast hash falls to a wordlist, so hashes got salts, then cost, then memory. A login that treats an unknown user differently lists your accounts. A wrapped legacy hash can be shucked against another breach. The exercises follow the order the field adopted these (fast hash, salt, PBKDF2, bcrypt, scrypt, Argon2) and end with a store that could be deployed: Argon2id from `node:crypto`, a salt per user, a versioned pepper, PHC strings, rehash on login, and wrapping for whatever the old database holds. bcrypt appears as a legacy format to read and migrate away from, through a labelled model. It is not a dependency.

## Specs

| Spec                                                         | Status                                         |
| ------------------------------------------------------------ | ---------------------------------------------- |
| RFC 9106, Argon2 (sections 1, 3.1, 4, 5.3, 7)                | RFC, stable                                    |
| RFC 7914, scrypt (sections 2, 6, 11, 12)                     | RFC, stable                                    |
| RFC 8018, PKCS #5 v2.1, PBKDF2 (section 5.2)                 | RFC, stable                                    |
| RFC 8265, PRECIS for usernames and passwords (section 4.2.2) | RFC, stable                                    |
| NIST SP 800-63B-4, section 3.1.1.2                           | final, July 2025                               |
| C2SP phc-strings                                             | maintained spec, editor's copy read 2026-12-15 |
| OWASP Password Storage Cheat Sheet                           | living document, read 2026-12-15               |
| OWASP Authentication Cheat Sheet                             | living document, read 2026-12-15               |

Exercise 07 uses a model of bcrypt (`bcrypt_model.ts`) that reproduces only its 72-byte cut.

## In real code

Use Node's own `crypto.argon2` (Argon2id) or a maintained library such as `argon2`. They compute the hash, and still leave to you the maximum length, NFC, the unknown-user dummy hash, the PHC column, rehash on login, and the pepper and its rotation.
