# 08 OAuth 2.0

OAuth 2.0 moves a user's permission through a browser, which an attacker can also use. A client can be sent to the wrong server, a code can be redeemed twice or by someone else, a callback can be started by an attacker, and a token can be replayed at an API it was never meant for. The exercises cover the rules that closed those holes: exact redirect URI matching, single-use codes bound to a client, PKCE with S256 that the server insists on, `state` kept per browser, the `iss` check, audience-restricted tokens, rotated refresh tokens, and a backend that keeps tokens away from page scripts. The wire exercise has a `state` bug that no unit test sees. The capstone runs openid-client against the same attacks.

Specs (status as of 2026-12):

- RFC 6749, OAuth 2.0: Proposed Standard, October 2012
- RFC 9700, OAuth 2.0 Security Best Current Practice (BCP 240): January 2025
- RFC 7636, PKCE: Proposed Standard, September 2015
- RFC 9207, Issuer identification: Proposed Standard, March 2022
- RFC 8414, Authorization server metadata: Proposed Standard, June 2018
- RFC 8707, Resource indicators: Proposed Standard, February 2020
- RFC 8693, Token exchange: Proposed Standard, January 2020
- RFC 7662, Token introspection: Proposed Standard, October 2015
- RFC 8628, Device authorization grant: Proposed Standard, August 2019
- RFC 10017, OAuth 2.0 for browser-based applications (BCP 212): August 2026
- OAuth 2.1, draft-ietf-oauth-v2-1-18: Internet-Draft, not an RFC
- RFC 6265bis, cookies: draft -22, approved, no RFC number yet

Exercises:

| Exercise                         | Kind   | Idea                                                            |
| -------------------------------- | ------ | --------------------------------------------------------------- |
| 01_delegation_not_login          | fix    | an access token is not a login                                  |
| 02_wire_state                    | wire   | `state` made in one module, checked in another                  |
| 03_forge_redirect_pattern        | forge  | wildcard and prefix redirect matching                           |
| 04_exact_redirect_uri            | fix    | compare redirect URIs as exact strings                          |
| 05_no_open_redirector            | fix    | the client must not forward codes anywhere                      |
| 06_code_single_use               | fix    | second redemption revokes the tokens                            |
| 07_code_bound_to_client          | fix    | a code belongs to one client and redirect URI                   |
| 08_pkce_s256                     | vector | RFC 7636 Appendix B                                             |
| 09_refuse_plain                  | fix    | S256 only                                                       |
| 10_pkce_downgrade                | fix    | a code without a challenge takes no verifier                    |
| 11_mix_up_iss                    | fix    | `iss` must be the server the user was sent to                   |
| 12_metadata_issuer               | fix    | metadata must name the issuer it was fetched for                |
| 13_refresh_rotation              | fix    | reuse of a rotated token revokes the family                     |
| 14_resource_indicators           | fix    | audience-restrict to the requested resource                     |
| 15_token_exchange_narrows        | fix    | an exchange narrows scope, never widens                         |
| 16_introspection_auth            | fix    | introspection needs client authentication                       |
| 17_device_user_code              | choose | user code entropy and attempts                                  |
| 18_device_slow_down              | fix    | `slow_down` raises the interval for good                        |
| 19_browser_app_architecture      | choose | BFF, token home, session cookie                                 |
| 20_implicit_and_password_removed | fix    | the two removed grants                                          |
| 21_real_openid_client            | real   | openid-client 6 configured against the attacks                  |
| 22_mixed_oauth                   | mixed  | all the callback checks, plus a new session id and cookie flags |

In real code: use openid-client or oauth4webapi, which verify metadata issuer, `iss` and PKCE parameters for you. They still leave to the caller the per-browser storage of `state` and the PKCE verifier, exact redirect URI registration, and what a token is allowed to do at your API.
