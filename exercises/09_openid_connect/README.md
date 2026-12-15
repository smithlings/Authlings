# 09 OpenID Connect

OAuth 2.0 says an app got a token. OpenID Connect adds a signed statement about who signed in, the ID token, and nearly every rule in this chapter is about whose statement it is and for whom. A token that has only had its signature checked still says nothing about who it was issued to or which login it belongs to. An ID token is addressed to one client, so `aud` has to be checked, and every audience in it has to be one the client trusts. A `nonce` ties it to the browser that asked, `at_hash` ties it to the access token that came with it, and the user it names is the pair of `iss` and `sub`, never the email claim (nOAuth, 2023). An ID token is also not an access token, even though both are JWTs from the same issuer, and a logout token is neither. The capstone runs openid-client against these attacks and shows what it checks by default and what it leaves to the caller.

Specs (status as of 2026-12):

- OpenID Connect Core 1.0: Final, incorporating errata set 2 (December 2023)
- OpenID Connect Discovery 1.0: Final, incorporating errata set 2
- OpenID Connect Back-Channel Logout 1.0: Final, incorporating errata set 1
- RFC 9068, JWT profile for access tokens: Proposed Standard, October 2021
- RFC 9700, OAuth 2.0 Security Best Current Practice (BCP 240): January 2025
- RFC 8725, JWT Best Current Practices (BCP 225): February 2020
- RFC 6265bis, cookies: draft -22, approved, no RFC number yet

Exercises:

| Exercise                        | Kind   | Idea                                                  |
| ------------------------------- | ------ | ----------------------------------------------------- |
| 01_id_token_audience            | fix    | the `aud` claim must contain this client              |
| 02_nonce_binds_session          | fix    | the `nonce` is the one this browser sent              |
| 03_untrusted_audiences          | fix    | every audience in the token must be trusted           |
| 04_at_hash                      | vector | left-most half of the hash, Core Appendix A.3 and A.4 |
| 05_iss_sub_identity             | fix    | a user is `iss` plus `sub`, never the email (nOAuth)  |
| 06_id_token_is_not_access_token | fix    | an API requires `typ` `at+jwt`                        |
| 07_backchannel_logout_token     | fix    | a logout token has `events` and no `nonce`            |
| 08_real_openid_client           | real   | openid-client 6 configured against the attacks        |
| 09_mixed_openid_connect         | mixed  | claims, account and session in one sign-in callback   |

The tests in 08 and 09 run a provider from `fixtures/provider.ts`: it signs ID tokens with ES256 and lets a user choose the email in the token, as a multi-tenant provider that does not verify it would. openid-client reads `Date.now()`, so the capstone pins `Date` to the same instant as the kit clock.

Discovery's issuer match (Discovery section 4.3) is the same rule as RFC 8414 section 3.3, so it is exercised in `08_oauth/12_metadata_issuer` and in that chapter's capstone.

In real code: use openid-client (or oauth4webapi), which check `iss`, `aud`, `exp`, `iat` and the nonce you give them. It still leaves to the caller the per-browser storage of the nonce, the signature of an ID token from the token endpoint (Core section 3.1.3.7 lets TLS stand in; `enableNonRepudiationChecks` turns the check on), extra audiences when `azp` names this client, which account a user is, and the `at+jwt` and logout token checks at your own endpoints.
