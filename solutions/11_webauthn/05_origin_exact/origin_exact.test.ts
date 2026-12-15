import assert from "node:assert/strict";
import { test } from "node:test";
import { ATTACKER_ORIGIN, enrol, newChallenge, ORIGIN, RP_ID, receive } from "../fixtures/ceremony.ts";
import { verifyAssertion } from "./origin_exact.ts";

export const shipped_failure = "an origin that only starts with the expected origin must be refused";

const challenge = newChallenge();
const expected = { challenge, origin: ORIGIN, rpId: RP_ID, userVerification: "required" } as const;
const ceremony = { rpId: RP_ID, origin: ORIGIN, challenge, userVerified: true } as const;

test("origins that start with the expected one are refused", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	for (const origin of [ATTACKER_ORIGIN, `${ORIGIN}:8443`, "https://example.comcast.invalid"]) {
		const assertion = await authenticator.authenticate({ ...ceremony, origin });
		await assert.rejects(
			verifyAssertion(receive(assertion.json), expected, record),
			`an origin that only starts with the expected origin must be refused: ${origin} (WebAuthn Level 3 section 13.4.9)`,
		);
	}
});

test("origins that end with, or embed, the expected host are refused", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	for (const origin of ["https://notexample.com", "https://attacker.invalid/https://example.com", "http://example.com"]) {
		const assertion = await authenticator.authenticate({ ...ceremony, origin });
		await assert.rejects(
			verifyAssertion(receive(assertion.json), expected, record),
			`${origin} is not the expected origin (section 13.4.9)`,
		);
	}
});

test("the expected origin is accepted", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const assertion = await authenticator.authenticate(ceremony);
	await assert.doesNotReject(verifyAssertion(receive(assertion.json), expected, record), "the expected origin must be accepted");
});
