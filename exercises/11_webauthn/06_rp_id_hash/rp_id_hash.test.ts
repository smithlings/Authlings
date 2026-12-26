import assert from "node:assert/strict";
import { test } from "node:test";
import { enrol, newChallenge, ORIGIN, RP_ID, receive } from "../fixtures/ceremony.ts";
import { verifyAssertion } from "./rp_id_hash.ts";

export const shipped_failure = "rpIdHash must be the SHA-256 of the RP ID";

const challenge = newChallenge();
const expected = { challenge, origin: ORIGIN, rpId: RP_ID, userVerification: "required" } as const;
const ceremony = { rpId: RP_ID, origin: ORIGIN, challenge, userVerified: true } as const;

test("authenticator data for another RP ID is refused, even on the right origin", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	for (const rpIdHashOf of ["example.org", "login.example.com", "EXAMPLE.COM"]) {
		const assertion = await authenticator.authenticate({ ...ceremony, tamper: { rpIdHashOf } });
		await assert.rejects(
			verifyAssertion(receive(assertion.json), expected, record),
			`rpIdHash must be the SHA-256 of the RP ID: a hash of ${rpIdHashOf} must be refused (WebAuthn Level 3 section 7.2)`,
		);
	}
});

test("the hash of the RP ID is accepted", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const assertion = await authenticator.authenticate(ceremony);
	await assert.doesNotReject(verifyAssertion(receive(assertion.json), expected, record), "the hash of example.com must be accepted");
});
