# authlings

Small pieces of broken auth code that you fix one at a time. Each one is
wrong in the place a standard closes a hole, names the RFC section and the
attack, and is checked by tests that send that attack.

Security responsibilities that are distributed across too many independently configured components are easier to misunderstand, overlook, or incorrectly integrate. Combine this with the fact that a faculty or professional environments are always rushing to fight a timeline and cram information, we have built an increasingly unfriendly environment for getting things done right.

## Why

"It works" and "it solves the problem it was meant to solve" are two very
different claims. An RFC isn't just an API spec you go and implement. Every
one of them exists because there was some problem that needed solving, and
a lot of the rules in there exist to close one specific hole.

Too often people are taught to follow standards, documentation and security
advice without understanding why those rules exist in the first place.
Institutions and common resources talk about "how secure" and not really
"secure how". So each exercise here asks the question I want to become a
reflex: for every rule in a standard, what attack is this stopping, and
which parts of my system have to cooperate to stop it.

Most security advice reaches you as one short sentence that is true
somewhere and was never finished. "SHA-256 is secure" is true when you need
integrity, a signature or an HMAC. It stops being true on passwords. Whoever
steals your database is guessing as fast as their hardware allows, and
SHA-256 was designed to be fast, so the strength of the hash never comes
into it. Finishing that sentence takes two questions. Secure how: what is
this actually good at? How secure: once I have the right kind of tool, are
its parameters right, and would I notice if they weren't? A lot of the
exercises here are those two questions with a failing test attached.

A few more, finished the way I would:

| The sentence               | True when                                                  | Breaks when                                                     | Where it is here         |
| -------------------------- | ---------------------------------------------------------- | --------------------------------------------------------------- | ------------------------ |
| SHA-256 is secure          | you need integrity, signatures or HMAC                     | you use it on passwords                                         | 02_password_storage      |
| Follow the RFC             | you know what each rule is there to stop                   | the guarantee spans several modules and nobody owns checking it | 01_foundations, 08_oauth |
| Never roll your own crypto | it means ciphers, hashes and signature schemes             | it is read as "never write the policy around them"              | 07_jose                  |
| If it works, it works      | one module has one job and nobody else relies on its edges | other modules rely on properties nobody wrote down              | the `wire` exercises     |

The OAuth `state` parameter is the example I keep coming back to, and the
first exercise is about it. RFC 6749 marks it RECOMMENDED, plenty of login
flows read that as optional and leave it out, and a flow with neither
`state` nor PKCE lets an attacker sign a victim in to the attacker's own
account. "Follow the RFC" was true. It just stopped before "and know what
each rule is there to stop". A rule that is optional in the text can still
be the only thing holding a guarantee up, and the opposite can be true as
well: a rule can be followed carefully and defend against an attack your
design does not even have. Telling those two apart is the skill I am
after, and no list can hand it to you.

## Requirements

- Node 26 or later (I run 26.15). Node runs the `.ts` files directly, so
  there is no build step.
- Network access once, for `npm install`. The dev dependencies are
  TypeScript 7.0.2, Biome 2.6.11, fast-check 4.11.0 and lefthook 2.3.2,
  plus the libraries the capstone exercises configure: jose 6.3.1,
  openid-client 6.9.1, oauth4webapi 3.8.9, @simplewebauthn/server 14.2.0
  and @cedar-policy/cedar-wasm 4.15.0. The exercises themselves never touch
  the network.

## Usage

```
git clone https://github.com/smithlings/authlings && cd authlings
npm install && npm run watch
```

`watch` opens the first unfinished exercise and re-checks it every time you
save. Open the file it names and read the comment at the top: the idea, the
attack it stops, the spec section with a quote, a small example, and a TODO
list. When the file type-checks and its tests pass, delete the
`// I AM NOT DONE` line and `watch` moves on.

`npm run list` shows progress, `npm run run -- 07_jose/05_refuse_alg_none`
checks one exercise, and `npm run verify` checks them all.

## How an exercise is checked

The runner type-checks the exercise's directory with `tsc` in strict mode,
then runs its test file with `node --test`. The tests send the attack: a
token with `alg: none`, a code redeemed twice, a redirect to
`attacker.invalid`. They pass only when your code refuses it. Each
assertion message says what was expected and which section asks for it.

There are five kinds of exercise:

- fix: repair a verifier, flow or config so it refuses the attack.
- forge: write the attack against a vulnerable verifier in the same file.
  The fix for the same hole comes next.
- vector: implement a spec algorithm until the RFC's own test vectors
  pass.
- wire: connect two modules that are each correct alone. Only the test of
  the whole flow can see the bug.
- choose: pick parameters or a design as typed values, checked against the
  spec's numbers.

## Working through an exercise

Open the file `watch` names and read the comment at the top before you
touch any code. It tells you the idea, the attack, the spec section, and
what to change. Then:

1. Say what you expect to fail, and why, before you run anything. A wrong
   guess teaches you more than a right one.
2. Read the whole error message, including the assertion text. It names
   the section that asks for the behaviour.
3. Change one thing at a time. If you change three things and the test goes
   green, you do not know which one mattered, and you may have hidden the
   bug without fixing it.
4. When it passes, put the old line back and watch the test fail again. A
   test you have never seen fail has not shown you much.
5. Only then open `solutions/` and compare. Mine is one answer, not the
   answer.

If you are stuck for a while, that is normal and it is where most of the
learning is, so give it real time before you look anything up. When you do
look, ask three things about the rule in front of you. What happens if I
don't do this? What would make this rule false? Where did it come from?
The first you can answer by breaking the code on purpose, the second by
reading the spec's security considerations, and the third by reading the
older RFC or the issue thread it came out of. If none of that works, ask
someone, and phrase it as "what is this rule protecting against?". That
question is easy to answer and hard to brush off.

## Reading the requirement words

Not every sentence in a spec weighs the same, and a lot of the mistakes in
the exercises come from treating them as if they did.

- MUST and MUST NOT: you cannot skip these and still claim to implement the
  spec.
- SHOULD and RECOMMENDED: you can skip them only when you understand what
  they were for, accept the cost, and have a reason you could write down.
  They are not the same as MAY.
- MAY and OPTIONAL: genuinely up to you.
- Best current practice documents, such as RFC 8725 or RFC 9700: advice
  from people who watched the attacks happen. Very useful, but they are not
  protocol rules, and some of what they say is about how to deploy, not
  what to build.
- Informational documents and drafts: context, and a draft can change or
  disappear.

Each chapter README lists the specs it cites with their status, so you can
tell which kind of sentence you are reading. The first exercise in
`01_foundations` is about exactly this.

## What a passing test means

A green check means the attack as I wrote it is refused by the code as you
wrote it. It does not mean the code is secure. A test can show that one
attack works against a vulnerable version and fails against a repaired one.
It cannot show that no other attack exists. That limit matters most for
cryptography, for protocol state, and for anything with two parties or two
modules, where each part can be correct alone and the guarantee still
fails between them. The `wire` exercises exist for that reason, and they
only show one such gap each.

So when an exercise passes, ask what it did not test. If you can name an
attack your fix would still let through, you have learned the thing the
exercise was for. For anything real, use the libraries in each chapter
README and get a review from someone qualified.

## Chapters

| Chapter                      | Covers                                                                                                    |
| ---------------------------- | --------------------------------------------------------------------------------------------------------- |
| 01_foundations               | RFC 2119 words, strict base64url, UTF-8 and JSON, CSPRNG tokens, constant-time compare, HMAC, HKDF        |
| 02_password_storage          | from unsalted SHA-256 to Argon2id: salts, PBKDF2, bcrypt's limits, scrypt, PHC strings, pepper, migration |
| 03_password_policy           | NIST SP 800-63B-4 rules, blocklists, breached-password checks, enumeration, throttling                    |
| 04_http_auth                 | 401 and 403, Basic, Bearer grammar, duplicate headers, error codes, Digest                                |
| 05_sessions_and_browsers     | cookie attributes and prefixes, fixation, timeouts, logout, CSRF, Fetch Metadata, CORS                    |
| 06_otp_and_mfa               | HOTP and TOTP vectors, drift, replay, rate limits, recovery codes, push fatigue, step-up                  |
| 07_jose                      | JWS by hand, `alg` attacks, key confusion, `kid`, `crit`, claims, typing, JWE, JWKS, jose                 |
| 08_oauth                     | `state`, redirect URIs, PKCE, mix-up, refresh rotation, audiences, device grant, openid-client            |
| 09_openid_connect            | ID token validation, `nonce`, `azp`, `at_hash`, identity by `iss` and `sub`, logout tokens                |
| 10_sender_constraint         | DPoP proofs, thumbprints, `ath`, `htu`, replay stores, server nonces, mTLS binding, oauth4webapi          |
| 11_webauthn                  | clientDataJSON, origin and RP ID, flags, signatures, COSE keys, sign counts, @simplewebauthn/server       |
| 12_authorization             | BOLA, BFLA, mass assignment, RBAC, ABAC, default deny, ReBAC, confused deputy, macaroons, Cedar           |
| 13_account_lifecycle         | reset tokens, Host header poisoning, Unicode collisions, magic links, session revocation                  |
| 14_pki_and_transport         | SAN matching, wildcards, path validation, key usage, mTLS identity, CT proofs, ACME, SPIFFE               |
| 15_federation_and_enterprise | SAML signature wrapping, toy Kerberos and NTLM relay, LDAP binds, RADIUS, SCIM, SSH certificates          |
| 16_signatures_and_workloads  | HTTP Message Signatures, AWS SigV4, CI OIDC trust policies, Security Event Tokens, SD-JWT                 |
| 17_latest                    | drafts and new RFCs, each pinned to a revision, rebuilt when standards move                               |

Each chapter has a README with the story of the chapter, the specs it
cites and their status, and the library production code uses for it.

## Solutions

The answers are in `solutions/`, with the same paths. Look there after you
have a passing answer, to compare yours with mine.

Nothing in `exercises/` or `solutions/` is for production: it is written to
show the bytes, and each chapter README names the library to use instead.

## Not included

- Libraries for production. Use `node:crypto` and WebCrypto, jose,
  openid-client or oauth4webapi, @simplewebauthn/server, and Cedar. Each
  chapter README says which, and what it still leaves to you.
- Checklists. The [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org)
  covers them.
- Cryptanalysis: padding oracles, invalid curves, hash collisions.
  [cryptopals](https://cryptopals.com) teaches those.
- Attacking live systems. [PortSwigger Web Security Academy](https://portswigger.net/web-security)
  has hosted labs. The attacks here target code in the same file.

## Known quirks

- Your editor reports errors under `exercises/`. They are the exercises.
- One check takes about 0.4 seconds on my 6-core machine, most of it
  starting `tsc` and `node --test`.
- `watch` re-checks from the exercise you are on. Breaking an earlier one
  again shows up in `npm run list`, not in `watch`.
- npm 12 warns during `npm install` that lefthook's install script was
  blocked. lefthook only runs git hooks for people changing the repo, so
  the exercises work without it.
- Untested on Windows. CI runs Linux and macOS.

## Guides

- [Writing an exercise](guides/writing-exercises.md)
- [The latest chapter and its rotation](guides/latest.md)
- [Spec status](guides/spec-status.md)
- [Credits and sources](CREDITS.md)

## Licence

MIT. See [LICENSE](LICENSE).

## Lore

The name and the format come from [rustlings](https://github.com/rust-lang/rustlings).
Made this because I realized most people are not ready to build auth properly.

> Sidenote: this isn't me being critical of the express framework, but I disagree with using it in production because it is relatively bloated (when you bring in a bunch of express specific middlewares and stuff it gets big really fast), while still being minimal in feature (in that sense lacking, back then async await error handing being missing in v4 led to a bunch of weird asyncHandler implementations), and still requiring a lot of things for us to harden and do, DX wise. I think it is still an ok framework or webserver for working with, and I actually recommend express for learning, but I still favour modern frameworks that provide these capabilities natively or with a smaller dep footprint. It might seem a little random to put this here but I tend to notice more mistakes relating to auth appearing in the express framework due to cognitive overload. Of course this could be a misinterpretation given that express is an insanely popular project.
> TLDR: I seem to notice that devs working with experss have a lot more mistakes and I think it is due to the amount of responsibility and work we need to do to make it secure.

## LLM assistance

Yes, this project was made with the help of LLMs, not because I am lazy or anything but the sheer number of notes and comments that were required to add as comment blocks was crazy. Most of the items in this repo were still done by hand.
