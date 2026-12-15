import assert from "node:assert/strict";
import { test } from "node:test";
import { type IssuedCode, verifierFits } from "./pkce_downgrade.ts";

export const shipped_failure = "PKCE downgrade";

// RFC 7636 Appendix B.
const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

const victimsCode: IssuedCode = { clientId: "shop-web", sub: "user-4711", codeChallenge: challenge };
// The attacker removed code_challenge from their own authorization request.
const strippedCode: IssuedCode = { clientId: "shop-web", sub: "attacker" };

test("a code with a challenge is redeemed with its verifier", async () => {
	assert.equal(await verifierFits(victimsCode, verifier), true);
});

test("a code minted without a challenge is refused when a verifier arrives", async () => {
	assert.equal(
		await verifierFits(strippedCode, verifier),
		false,
		"PKCE downgrade: a verifier for a code issued without code_challenge must be refused (RFC 9700 section 4.8.2)",
	);
});

test("a code with a challenge needs a verifier, and the right one", async () => {
	assert.equal(
		await verifierFits(victimsCode, null),
		false,
		"a code issued with code_challenge must not be redeemed without code_verifier (RFC 9700 section 2.1.1)",
	);
	assert.equal(await verifierFits(victimsCode, "x".repeat(43)), false, "a wrong verifier must be refused (RFC 7636 section 4.6)");
});
