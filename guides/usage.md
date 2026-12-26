# Working through an exercise

Open the file that `watch` names and read the comment at the top before you touch any code. It
has the idea, the attack it stops, the spec section with a quote, a small example, and a TODO
list.

1. Say what you expect to fail, and why, before you run anything. A wrong guess teaches you
   more than a right one.
2. Read the whole error message. It names the section that asks for the behaviour.
3. Change one thing at a time. If you change three things and the test goes green, you do not
   know which one fixed it.
4. When it passes, put the old line back and watch the test fail again.
5. Only then open `solutions/` and compare. Mine is one answer, not the answer.

Being stuck for a while is normal, so give it real time before you look anything up. When you do
look, ask three things about the rule in front of you:

- What happens if I don't do this? Break the code and see.
- What would make this rule false? Read the spec's security considerations.
- Where did it come from? Read the older RFC or the issue thread it came out of.

If none of that works, ask someone "what is this rule protecting against?".

## Commands

`npm run list` shows progress, `npm run run -- 07_jose/05_refuse_alg_none` checks one exercise,
and `npm run verify` checks them all.

`watch` re-checks from the exercise you are on. If you break an earlier one again, only
`npm run list` shows it.

## How an exercise is checked

The runner type-checks the exercise's directory with `tsc` in strict mode, then runs its test
file with `node --test`. This takes about 0.4 seconds on my 6-core machine. The tests send the
attack: a token with `alg: none`, a code redeemed twice, a redirect to `attacker.invalid`. They
pass only when your code refuses it.

There are five kinds of exercise:

- fix: repair a verifier, flow or config so it refuses the attack.
- forge: write the attack against a vulnerable verifier in the same file. The fix for the same
  hole comes next.
- vector: implement a spec algorithm until the RFC's own test vectors pass.
- wire: connect two modules that are each correct alone. Only the test of the whole flow can see
  the bug.
- choose: pick parameters or a design as typed values, checked against the spec's numbers.

## What a passing test means

The attack as I wrote it is refused by the code as you wrote it. That does not make the code
secure, because a test cannot show that no other attack exists. Two parts can also be correct
alone and still fail together, which is what the `wire` exercises are for.

So when an exercise passes, ask what it did not test. For anything real, use the libraries in
each chapter README and get a review from someone qualified.

## Reading the requirement words

- MUST and MUST NOT: you cannot skip these and still claim to implement the spec.
- SHOULD and RECOMMENDED: you can skip them only when you understand what they were for, accept
  the cost, and have a reason you could write down.
- MAY and OPTIONAL: up to you.
- Best current practice documents, such as RFC 8725 or RFC 9700: advice from people who watched
  the attacks happen. They are not protocol rules, and some of it is about how to deploy.
- Informational documents and drafts: context. A draft can change or disappear.

Each chapter README lists the specs it cites with their status. The first exercise in
`01_foundations` is about these words.

## What gets installed

`npm install` needs the network once. The exercises never touch it. Node runs the `.ts` files
directly, so there is no build step. I run Node 26.15.

The dev dependencies are TypeScript, Biome, fast-check and lefthook, plus the libraries that the
capstone exercises configure: jose, openid-client, oauth4webapi, @simplewebauthn/server and
@cedar-policy/cedar-wasm. The versions are in `package.json`.

npm 12 warns that lefthook's install script was blocked. lefthook only runs git hooks for people
changing the repo, so the exercises work without it.
