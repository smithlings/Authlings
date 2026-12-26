import assert from "node:assert/strict";
import { test } from "node:test";
import { audience, issuer } from "../fixtures/tokens.ts";
import { checkClaims } from "./iss_exact_aud_contains.ts";

export const shipped_failure = "a look-alike issuer must be refused";

const expected = { issuer, audience };

test("a look-alike issuer is refused", () => {
	for (const iss of [
		`${issuer}.attacker.invalid`,
		`${issuer}/tenant-b`,
		`https://attacker.invalid/?${issuer}`,
		`${issuer.toUpperCase()}`,
	]) {
		assert.equal(
			checkClaims({ iss, aud: audience }, expected),
			false,
			`a look-alike issuer must be refused: ${iss} is not ${issuer} (RFC 9068 section 4)`,
		);
	}
});

test("a look-alike audience is refused", () => {
	for (const aud of [`${audience}.attacker.invalid`, `${audience}/admin`, [`https://other.example.org`, `${audience}/admin`]]) {
		assert.equal(
			checkClaims({ iss: issuer, aud }, expected),
			false,
			`aud ${JSON.stringify(aud)} does not name ${audience} (RFC 7519 section 4.1.3)`,
		);
	}
});

test("the audience may be one string or an array that contains the service", () => {
	assert.equal(checkClaims({ iss: issuer, aud: audience }, expected), true, "a single audience string is accepted when equal");
	assert.equal(
		checkClaims({ iss: issuer, aud: ["https://billing.example.com", audience] }, expected),
		true,
		"an array that contains the audience is accepted (RFC 7519 section 4.1.3)",
	);
});

test("a missing issuer or audience is refused", () => {
	assert.equal(checkClaims({ aud: audience }, expected), false, "no iss, no token");
	assert.equal(
		checkClaims({ iss: issuer }, expected),
		false,
		"an aud-less token must be rejected when the service expects an audience (RFC 7519 section 4.1.3)",
	);
});
