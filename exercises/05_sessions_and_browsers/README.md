# 05 Sessions and browsers

A browser attaches a cookie to every request for the site that set it, whoever caused the request. Scripts, sibling subdomains and other origins can also act in ways the server never sees. After login the cookie is the user, so each exercise here closes one way for someone else to hold it, write it or use it.

The rules: the ID is random and points at server state. The cookie is `Secure` and `HttpOnly`, and the `__Host-` prefix makes the browser refuse a cookie a sibling subdomain tries to plant. The server refuses requests that carry two cookies of one name, issues a new ID at login, ends sessions by idle time and by age, and deletes the session at logout. State changes need a CSRF token or a `Sec-Fetch-Site` check, `SameSite=None` is a decision made with that risk in mind, CORS answers only for exact origins, and tokens stay out of `localStorage`. I wrote the two forge exercises (cookie tossing, a CORS read from another site) before their fixes, so each fix has an attack to stop.

Specs (status as of 2026-12):

- RFC 6265bis, cookies: draft -22 (1 December 2025), approved, in the RFC Editor queue, no RFC number yet
- WHATWG Fetch Standard (CORS protocol): Living Standard
- Fetch Metadata Request Headers (`Sec-Fetch-Site`): W3C Working Draft
- NIST SP 800-63B-4, session management and AAL timeouts: Final, July 2025
- OWASP Session Management and CSRF Prevention cheat sheets: living documents

Exercises:

| Exercise                       | Kind  | Idea                                                       |
| ------------------------------ | ----- | ---------------------------------------------------------- |
| 01_opaque_session_id           | fix   | the cookie holds a random ID, never the user               |
| 02_cookie_attributes           | fix   | Secure, HttpOnly and an explicit SameSite                  |
| 03_forge_cookie_tossing        | forge | a sibling subdomain plants a session cookie                |
| 04_host_prefix                 | fix   | `__Host-` and no Domain                                    |
| 05_duplicate_cookie_names      | fix   | two cookies of one name are refused                        |
| 06_session_fixation            | fix   | a new ID at login                                          |
| 07_idle_and_absolute_timeouts  | fix   | the idle and overall limits of NIST SP 800-63B-4           |
| 08_logout_revokes              | fix   | logout deletes the server-side session                     |
| 09_csrf_synchronizer_token     | fix   | a token bound to the session                               |
| 10_csrf_fetch_metadata         | fix   | allow unsafe requests only from `same-origin` or `none`    |
| 11_samesite_none               | fix   | `SameSite=None` sends the cookie everywhere                |
| 12_forge_cors_reflect          | forge | read a signed-in user's data from another site             |
| 13_cors_allowlist              | fix   | exact origins and `Vary: Origin`                           |
| 14_cors_suffix_and_null        | fix   | prefix matching and the `null` origin                      |
| 15_tokens_not_in_local_storage | fix   | an XSS reads every token in `localStorage`                 |
| 16_mixed_login_form            | mixed | login CSRF, fixation and logout, with passwords from 01-02 |

In real code: use express-session (or your framework's session layer) and the `cors` package. express-session has `req.session.regenerate(cb)`, which issues a new ID, and `req.session.destroy(cb)`, which deletes the session; you have to call them at login and at logout. `cors` sends `Access-Control-Allow-Origin: *` unless you set `origin`, and an `origin` array accepts strings and RegExps, so the exact-origin rule of exercises 13 and 14 is yours to write. The cookie name and attributes and the CSRF defence are also yours.
