import assert from "node:assert/strict";
import { test } from "node:test";
import { enrol, newChallenge, ORIGIN, RP_ID, receive } from "../fixtures/ceremony.ts";
import { verifyAssertion } from "./user_verification.ts";

export const shipped_failure = "user verification must be required when the policy says required";

const challenge = newChallenge();
const expected = { challenge, origin: ORIGIN, rpId: RP_ID, userVerification: "required" } as const;
const ceremony = { rpId: RP_ID, origin: ORIGIN, challenge, userVerified: true } as const;

test("an assertion with no user verification is refused when the policy requires it", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const assertion = await authenticator.authenticate({ ...ceremony, userVerified: false });
	await assert.rejects(
		verifyAssertion(receive(assertion.json), expected, record),
		"user verification must be required when the policy says required: a touch alone is not enough (WebAuthn Level 3 section 7.2)",
	);
});

test("with the policy preferred, a clear UV flag is ignored", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const assertion = await authenticator.authenticate({ ...ceremony, userVerified: false });
	await assert.doesNotReject(
		verifyAssertion(receive(assertion.json), { ...expected, userVerification: "preferred" }, record),
		"with preferred, the UV flag is ignored (section 7.2)",
	);
});

test("a verified assertion is accepted under both policies", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const assertion = await authenticator.authenticate(ceremony);
	await assert.doesNotReject(verifyAssertion(receive(assertion.json), expected, record));
	await assert.doesNotReject(verifyAssertion(receive(assertion.json), { ...expected, userVerification: "preferred" }, record));
});
