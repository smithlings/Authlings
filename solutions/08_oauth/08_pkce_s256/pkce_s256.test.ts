import assert from "node:assert/strict";
import { test } from "node:test";
import { codeChallengeS256, isCodeVerifier } from "./pkce_s256.ts";

export const shipped_failure = "the S256 challenge of the RFC 7636 Appendix B verifier";

// Copied verbatim from RFC 7636 Appendix B,
// https://www.rfc-editor.org/rfc/rfc7636#appendix-B
const appendixB = {
	octets: [
		116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132,
		141, 121,
	],
	codeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
	codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
};

test("the Appendix B verifier is the base64url encoding of its 32 random octets", () => {
	assert.equal(Buffer.from(appendixB.octets).toString("base64url"), appendixB.codeVerifier);
	assert.equal(isCodeVerifier(appendixB.codeVerifier), true);
});

test("the S256 challenge matches RFC 7636 Appendix B", async () => {
	assert.equal(
		await codeChallengeS256(appendixB.codeVerifier),
		appendixB.codeChallenge,
		"the S256 challenge of the RFC 7636 Appendix B verifier must be BASE64URL(SHA256(verifier)) (RFC 7636 section 4.2)",
	);
});

test("the challenge never reveals the verifier", async () => {
	const challenge = await codeChallengeS256(appendixB.codeVerifier);
	assert.notEqual(challenge, appendixB.codeVerifier, "S256 sends a hash, so reading the request does not give the verifier away");
	assert.match(challenge, /^[A-Za-z0-9_-]{43}$/, "a SHA-256 digest is 43 base64url characters with no padding");
});

test("verifiers outside 43 to 128 unreserved characters are not verifiers", () => {
	assert.equal(isCodeVerifier("a".repeat(42)), false);
	assert.equal(isCodeVerifier("a".repeat(129)), false);
	assert.equal(isCodeVerifier(`${"a".repeat(42)}+`), false);
});
