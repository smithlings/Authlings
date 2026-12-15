import assert from "node:assert/strict";
import { test } from "node:test";
import { ATTACKER_ORIGIN, enrol, newChallenge, ORIGIN, RP_ID, receive } from "../fixtures/ceremony.ts";
import { verifyAssertion } from "./origin_checked.ts";

export const shipped_failure = "an assertion collected on another origin must be refused";

const challenge = newChallenge();
const expected = { challenge, origin: ORIGIN, rpId: RP_ID, userVerification: "required" } as const;
const ceremony = { rpId: RP_ID, origin: ORIGIN, challenge, userVerified: true } as const;

test("an assertion collected on a look-alike origin is refused", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const assertion = await authenticator.authenticate({ ...ceremony, origin: ATTACKER_ORIGIN });
	await assert.rejects(
		verifyAssertion(receive(assertion.json), expected, record),
		"an assertion collected on another origin must be refused, even with a valid signature (WebAuthn Level 3 section 13.4.9)",
	);
});

test("the expected origin is accepted", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const assertion = await authenticator.authenticate(ceremony);
	await assert.doesNotReject(verifyAssertion(receive(assertion.json), expected, record), "the expected origin must be accepted");
});
