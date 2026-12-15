import assert from "node:assert/strict";
import { test } from "node:test";
import { checkScheme } from "./downgrade.ts";

export const shipped_failure = "a DPoP-bound token received as a bearer token must be refused";

const bound = { sub: "user-4417", cnf: { jkt: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" } };
const mtlsBound = { sub: "user-4417", cnf: { "x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg" } };
const plain = { sub: "user-4417" };

test("a DPoP-bound token received as a bearer token is refused", () => {
	assert.throws(
		() => checkScheme("Bearer mF_9.B5f-4.1JqM", bound),
		"a DPoP-bound token received as a bearer token must be refused: it needs no proof there (RFC 9449 section 7.2)",
	);
});

test("the scheme name is matched without regard to case", () => {
	for (const scheme of ["bearer", "BEARER", "bEaReR"]) {
		assert.throws(() => checkScheme(`${scheme} mF_9.B5f-4.1JqM`, bound), `${scheme} is the Bearer scheme (RFC 9110 section 11.1)`);
	}
});

test("a certificate-bound token is not a bearer token either", () => {
	assert.throws(
		() => checkScheme("Bearer mF_9.B5f-4.1JqM", mtlsBound),
		"any cnf member means the token must not be used by whoever holds it (RFC 7800 section 3)",
	);
});

test("an unbound token is a bearer token, and a bound token under DPoP passes this check", () => {
	assert.doesNotThrow(() => checkScheme("Bearer mF_9.B5f-4.1JqM", plain), "a token with no cnf is the plain bearer token it always was");
	assert.doesNotThrow(() => checkScheme("DPoP mF_9.B5f-4.1JqM", bound), "the DPoP scheme with a bound token reaches the proof checks");
	assert.doesNotThrow(() => checkScheme("dpop mF_9.B5f-4.1JqM", bound), "the DPoP scheme is case-insensitive");
});

test("an unbound token under the DPoP scheme, and any other scheme, is refused", () => {
	assert.throws(() => checkScheme("DPoP mF_9.B5f-4.1JqM", plain), "there is no key to compare with (RFC 9449 section 6)");
	assert.throws(() => checkScheme("Basic dXNlcjpwYXNz", plain), "only Bearer and DPoP are supported");
});
