# Writing an exercise

An exercise is a small piece of auth code that is wrong in the one place a
standard closes a hole. The learner fixes it, and a test proves the fix
closes that hole.

## Layout

```
exercises/NN_chapter/README.md
exercises/NN_chapter/NN_idea/idea.ts        the file the learner edits
exercises/NN_chapter/NN_idea/idea.test.ts   the checker, which the learner reads
solutions/NN_chapter/NN_idea/...            the same files, solved, marker removed
kit/                                        shared helpers, imported as #kit/<file>.ts
```

- One directory per exercise. The runner treats any directory with a
  `*.test.ts` file as an exercise. It type-checks every `.ts` file in that
  directory through a temporary config that extends the root
  `tsconfig.json`, then runs its `*.test.ts` files with `node --test`. Keep
  one test file per exercise, so "the first failure" has one meaning.
- File names use underscores, like the directories: `refuse_alg_none.ts`.
  The test imports the code as `./idea.ts`.
- Test files are byte-identical in `exercises/` and `solutions/`.
  `verify shipped` reports any difference.
- Files a whole chapter shares, such as certificates, go in a directory
  without a test file (`exercises/14_pki_and_transport/fixtures/`), copied
  to both trees.
- Import shared code as `#kit/clock.ts`, never with `../../../kit`. The
  mapping is in `package.json` under `imports`. Learners never edit `kit/`.
  See [kit/README.md](../kit/README.md).

## The exercise file

Line 1 is `// I AM NOT DONE`, then a blank line, then a header comment of
at most 20 lines. Aim for 15. In this order:

1. The idea, in one or two sentences.
2. The attack it stops, named concretely: a CVE, a GHSA, or a named attack
   such as login CSRF or the mix-up attack.
3. The spec: document, section, and a short verbatim quote in double
   quotes. Check the quote against the published text, and the status of
   the document against [spec-status.md](spec-status.md).
4. A minimal syntax example that is not the answer.
5. A numbered TODO list.

The learner should be able to solve the exercise from the header alone.

```ts
// I AM NOT DONE

// A JWS header names its own algorithm, so an attacker can name "none" and
// send no signature at all (Tim McLean, 2015, several libraries). RFC 8725
// section 3.1: libraries "MUST enable the caller to specify a supported set
// of algorithms and MUST NOT use any other algorithms".
//
//	if (!allowed.has(header.alg)) return refuse("alg");
//
// TODO:
//  1. Refuse a token whose alg is not in the allowlist, in any letter case.
```

Then the code, broken in one place, and the break is the idea. Do not hide
typos for the learner to find. A type error that names the idea is a fair
hint.

- Names come from real systems: `issuer`, `redirect_uri`, `client_id`,
  `cnf.jkt`. No `foo` and `bar`.
- Hosts use the reserved names: `example.com`, `example.org`, and anything
  under `.invalid` (`attacker.invalid`). Never a real company's domain.
- Time comes from a `now: () => number` parameter, which tests fill from
  `createClock` in `#kit/clock.ts`. No exercise reads `Date.now()` or starts
  a timer.
- Keys are made at test time with `#kit/keys.ts`. No private key is
  committed, except published ones copied from an RFC appendix.
- No network. Servers are `(request: Request) => Promise<Response>`
  functions called in-process.
- The file is Biome-clean as shipped: tabs, double quotes, explicit return
  types. The linter is off for `exercises/` so that unused names in broken
  code do not fail CI, but the formatter is on.

The solution keeps the header and drops the marker line and the blank line
after it. Nothing else in the header changes.

## The test file

```ts
import assert from "node:assert/strict";
import { test } from "node:test";
import { verify } from "./refuse_alg_none.ts";

export const shipped_failure = "a token with alg none must be refused";

test("a token with alg none is refused", async () => {
	assert.equal(await verify(noneToken), false, "a token with alg none must be refused (RFC 8725 section 3.1)");
});
```

- `node:test` and `node:assert/strict`, and kit. Nothing else, except the
  library a `real_<library>` exercise configures.
- The first statement after the imports is
  `export const shipped_failure = "...";` (see below).
- Test titles are sentences stating a rule of the domain: "a code is
  refused the second time it is redeemed", not "redeem works".
- Assertion messages say what was expected and why, with the spec section,
  so a failure reads as a hint:
  `"a token with alg none must be refused (RFC 8725 section 3.1)"`.
- The test sends the attack, not only the success case. A fix exercise
  that only checks the happy path proves nothing about the hole.
- Type-level checks use `// @ts-expect-error` on a line that must not
  compile. A shipped exercise where that line compiles fails with
  `TS2578: Unused '@ts-expect-error' directive`.
- Tests do not sleep and do not use the network.

## The failure reason

An exercise must fail as shipped for the reason its TODO names, and for no
other. The test file declares that reason on one line:

```ts
export const shipped_failure = "a token with alg none must be refused";
```

The value is a one-line double-quoted string with JSON escapes, on a line
of its own starting at column 0. It is exported so `tsc` does not report it
unused. The runner reads it from the file text and never imports it.

`npm run verify -- shipped` takes the first failure and checks that it
contains the declared text:

- When the type check fails, the first failure is the first `error TS` line
  from `tsc`, such as
  `idea.ts(12,3): error TS2578: Unused '@ts-expect-error' directive.`
  Declare the error code and a few words of it.
- When a test fails, it is the message of the first failing test, in the
  order `node --test` reports it. For an `assert` call with a message, that
  is the message you wrote. For a thrown error, it is the error's message.

Pick a distinctive part of one assertion message, not the spec citation:
"RFC 8725" appears in many messages, so it would match a failure in the
wrong test. `verify shipped` reports each of these as a bug:

- the exercise passes as shipped;
- it has no `// I AM NOT DONE` line;
- the declaration is missing, appears twice, is empty, or is not a one-line
  double-quoted string;
- the first failure does not contain the declared text (it prints both);
- a test file is missing from the solution or differs from it.

An exercise broken in two places usually shows up as the third item, which
is the point of the rule.

## Five kinds of exercise

Most are fix. The other four exist because the "why" is the subject.

| Kind   | The learner                                           | Checked by                                                      |
| ------ | ----------------------------------------------------- | --------------------------------------------------------------- |
| fix    | repairs a verifier, flow or config                    | tests that send the attack and expect refusal                   |
| forge  | writes the attack against a verifier in the same file | a test that expects the forged input to be accepted             |
| vector | implements a spec algorithm                           | the RFC's own test vectors, from `kit/vectors/` where they live |
| wire   | connects two modules that are each correct            | one integration test through the whole flow                     |
| choose | picks parameters or an architecture as typed values   | tests that check each value against the spec's numbers          |

- A forge exercise comes right before the fix for the same hole
  (`04_forge_alg_none`, then `05_refuse_alg_none`). Its shipped failure is
  the test that expects the forgery to be accepted. The attack targets code
  in the same directory, never a host.
- A vector exercise cites the appendix the vectors come from. Vectors used
  by more than one chapter go in `kit/vectors/`, copied verbatim and tested
  against `node:crypto`.
- A wire exercise has no unit test that can see the bug. Each module is
  correct alone; only the flow test fails (the `state` value made in the
  redirect builder and checked in the callback).
- A choose exercise exports typed values, such as
  `export const argon2id = { memoryKiB: 19_456, iterations: 2, parallelism: 1 }`,
  and the test cites where each bound comes from.

## A chapter

- Exercises go from easy to hard. The first is nearly solved. The last
  needs the whole chapter.
- At least one common-mistake exercise: the bug people ship, made to fail
  in the test so the learner sees it happen.
- Chapters 07 to 12 have a `real_<library>` exercise right before the mixed
  one: it configures the library production code uses (jose,
  openid-client, oauth4webapi, @simplewebauthn/server, Cedar) and runs the
  chapter's own attacks against that configuration. The lesson is what the
  library refuses by default and what it leaves to the caller. Check each
  claim about the library against the installed version's source.
- The last exercise is `NN_mixed_<topic>`. It uses this chapter and at
  least one earlier one.
- The chapter README has three parts: the story of the chapter in one
  paragraph, the specs it cites with the status of each from
  [spec-status.md](spec-status.md), and one "In real code" line naming the
  library people use for this in production and what it still leaves to
  the caller. That library is an industry one, never one of mine.
- Put each source in `CREDITS.md` under the chapter: RFCs and other
  specs, CVEs and advisories, write-ups.
- The last chapter, `17_latest`, follows [latest.md](latest.md).

## Checking it

```
npm run verify -- shipped 07_jose      # every exercise in 07 fails for its declared reason
npm run verify -- solutions 07_jose    # every solution in 07 passes
npm run run -- 07_jose/05_refuse_alg_none
npx biome check exercises/07_jose solutions/07_jose
```

A chapter is the start of a chapter name, so `07` works too. Read the
failure of a new exercise before you call it done, and open it once as the
learner will: header first, then the code.
