import assert from "node:assert/strict";
import { test } from "node:test";
import { registrationPolicy } from "./attestation_none.ts";

export const shipped_failure = "attestation must be none";

test("the policy asks for no attestation", () => {
	assert.equal(
		registrationPolicy.attestation,
		"none",
		"attestation must be none: the server does not use authenticator identity, and none is the default (WebAuthn Level 3 sections 5.4.7 and 14.4.1)",
	);
});

test("challenges are at least 16 bytes (section 13.4.3)", () => {
	assert.ok(registrationPolicy.challengeBytes >= 16, "a challenge needs at least 16 bytes");
});

test("a credential ID may be up to 1023 bytes (sections 6.5.1 and 7.1)", () => {
	assert.equal(registrationPolicy.credentialIdMaxBytes, 1023);
});

test("the ceremony timeout is inside the recommended range of 300000 to 600000 ms (section 15.1)", () => {
	assert.ok(
		registrationPolicy.timeoutMs >= 300_000 && registrationPolicy.timeoutMs <= 600_000,
		"the timeout must be in the recommended range",
	);
});
