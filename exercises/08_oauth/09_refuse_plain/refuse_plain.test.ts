import assert from "node:assert/strict";
import { test } from "node:test";
import { checkPkceParameters } from "./refuse_plain.ts";

export const shipped_failure = "the plain method must be refused";

// The challenge and verifier from RFC 7636 Appendix B.
const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

test("an S256 challenge is accepted", () => {
	assert.deepEqual(checkPkceParameters(new URLSearchParams({ code_challenge: challenge, code_challenge_method: "S256" })), {
		ok: true,
		challenge,
	});
});

test("plain is refused, because the challenge would be the verifier", () => {
	const result = checkPkceParameters(new URLSearchParams({ code_challenge: verifier, code_challenge_method: "plain" }));
	assert.equal(result.ok, false, "the plain method must be refused: the request would carry the verifier itself (RFC 9700 section 2.1.1)");
});

test("a challenge without a method is plain, and is refused", () => {
	const result = checkPkceParameters(new URLSearchParams({ code_challenge: verifier }));
	assert.equal(result.ok, false, "a missing code_challenge_method defaults to plain (RFC 7636 section 4.3) and must be refused");
});

test("unknown methods and missing challenges are refused", () => {
	assert.equal(checkPkceParameters(new URLSearchParams({ code_challenge: challenge, code_challenge_method: "s256" })).ok, false);
	assert.equal(checkPkceParameters(new URLSearchParams({ code_challenge_method: "S256" })).ok, false);
});
