# 12 Authorization: who may do what

Authentication says who is calling. Authorization says what that caller may
do. The rules exist because the mistakes repeat: an id in a path checked against the
session but not against the object, an admin function reachable by switching
the HTTP method, a body copied onto a record, a role handed out by someone
who does not hold it, an attribute read from the request, a policy set whose
answer depends on the order it was written in, a forbid that errors and
vanishes, a rewrite filed under the wrong relation, a deputy that spends its
own authority on a caller's behalf, a credential verifier that skips what it
cannot read. Each exercise breaks one of them, and the chapter ends in a
real Cedar policy set and a multi-tenant API that needs several at once.

## Exercises

| #   | Exercise             | Kind | The hole                                                  |
| --- | -------------------- | ---- | --------------------------------------------------------- |
| 01  | `object_owner`       | fix  | session user checked, object owner not (BOLA, API1:2023)  |
| 02  | `function_role`      | fix  | admin-ness read from the URL prefix (BFLA, API5:2023)     |
| 03  | `mass_assignment`    | fix  | request body spread onto the record (API3:2023)           |
| 04  | `role_grants`        | fix  | a role assigner promotes themself (RBAC self-promotion)   |
| 05  | `abac_environment`   | fix  | the hour taken from the request's Date header             |
| 06  | `forbid_overrides`   | fix  | first match wins, so order cancels a forbid               |
| 07  | `policy_errors`      | fix  | a forbid that throws is skipped, so Deny becomes Allow    |
| 08  | `relation_tuples`    | fix  | a rewrite on the wrong relation: viewers edit             |
| 09  | `confused_deputy`    | fix  | the compiler overwrites the billing file (Hardy, 1988)    |
| 10  | `macaroon_caveats`   | fix  | a caveat the verifier cannot evaluate is skipped          |
| 11  | `real_cedar`         | fix  | the tenant guardrail forbid is missing from the policies  |
| 12  | `mixed_multi_tenant` | fix  | an admin role honoured outside the tenant that granted it |

## Specs

Status from [guides/spec-status.md](../../guides/spec-status.md). The texts
were read on 2026-12-14.

- OWASP API Security Top 10, 2023 edition, API1, API3, API5: current edition.
- NIST SP 800-162, Guide to Attribute Based Access Control (ABAC) Definition
  and Considerations, sections 2 and 3.1.3.5: final (January 2014, updated
  2019).
- Cedar authorization documentation (docs.cedarpolicy.com), "Authorization":
  living documentation, read for cedar-wasm 4.15.0.
- Zanzibar: Google's Consistent, Global Authorization System, USENIX ATC
  2019, sections 2.1 and 2.3.1: published paper.
- Hardy, "The Confused Deputy", ACM Operating Systems Review 22(4), 1988:
  published paper.
- Birgisson et al., "Macaroons: Cookies with Contextual Caveats for
  Decentralized Authorization in the Cloud", NDSS 2014, section II.A:
  published paper.

## In real code

Production code uses a policy engine such as Cedar (`@cedar-policy/cedar-wasm`)
or a Zanzibar-style store, and a framework's route guards. They still leave
the caller to load the object and compare its owner, to build entities from
the server's own data rather than the request, to treat evaluation errors as
a denial (Cedar skips a policy that errors), and to scope every role to the
tenant that granted it.
