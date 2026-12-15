import assert from "node:assert/strict";
import { test } from "node:test";
import { enrol, newChallenge, ORIGIN, RP_ID, receive } from "../fixtures/ceremony.ts";
import { verifyAssertion } from "./challenge_matches.ts";

export const shipped_failure = "an assertion made for an older challenge must be refused";

const challenge = newChallenge();
const expected = { challenge, origin: ORIGIN, rpId: RP_ID, userVerification: "required" } as const;
const ceremony = { rpId: RP_ID, origin: ORIGIN, challenge, userVerified: true } as const;

test("an assertion made for an older challenge is refused", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const captured = await authenticator.authenticate({ ...ceremony, challenge: newChallenge() });
	await assert.rejects(
		verifyAssertion(receive(captured.json), expected, record),
		"an assertion made for an older challenge must be refused: compare with the challenge this server stored (WebAuthn Level 3 section 13.4.3)",
	);
});

test("a challenge that differs in one bit is refused", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const nearly = challenge.slice();
	nearly[31] = (nearly[31] ?? 0) ^ 1;
	const assertion = await authenticator.authenticate({ ...ceremony, challenge: nearly });
	await assert.rejects(
		verifyAssertion(receive(assertion.json), expected, record),
		"one flipped bit is a different challenge (section 7.2)",
	);
});

test("the assertion for the issued challenge is accepted", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const assertion = await authenticator.authenticate(ceremony);
	await assert.doesNotReject(verifyAssertion(receive(assertion.json), expected, record), "the issued challenge must be accepted");
});
