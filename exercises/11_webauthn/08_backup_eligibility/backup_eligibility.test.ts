import assert from "node:assert/strict";
import { test } from "node:test";
import { enrol, newChallenge, ORIGIN, RP_ID, receive } from "../fixtures/ceremony.ts";
import { verifyAssertion } from "./backup_eligibility.ts";

export const shipped_failure = "backup eligibility must not change after registration";

const challenge = newChallenge();
const expected = { challenge, origin: ORIGIN, rpId: RP_ID, userVerification: "required" } as const;
const ceremony = { rpId: RP_ID, origin: ORIGIN, challenge, userVerified: true } as const;

const UP = 0x01;
const UV = 0x04;
const BE = 0x08;
const BS = 0x10;

test("a device-bound credential that reports BE is refused", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const assertion = await authenticator.authenticate({ ...ceremony, tamper: { flags: UP | UV | BE } });
	await assert.rejects(
		verifyAssertion(receive(assertion.json), expected, record),
		"backup eligibility must not change after registration: BE 1 on a credential registered with BE 0 (WebAuthn Level 3 sections 6.1.3 and 7.2)",
	);
});

test("a synced credential that stops reporting BE is refused", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "synced" });
	const assertion = await authenticator.authenticate({ ...ceremony, tamper: { flags: UP | UV } });
	await assert.rejects(
		verifyAssertion(receive(assertion.json), expected, record),
		"BE 0 on a credential registered with BE 1 must be refused (section 7.2)",
	);
});

test("BS without BE is refused", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const assertion = await authenticator.authenticate({ ...ceremony, tamper: { flags: UP | UV | BS } });
	await assert.rejects(
		verifyAssertion(receive(assertion.json), expected, record),
		"BS 1 with BE 0 is not an allowed combination (section 6.1.3)",
	);
});

test("both flags set, and both clear, are accepted for the matching credential", async () => {
	for (const kind of ["synced", "device-bound"] as const) {
		const { authenticator, record } = await enrol({ algorithm: "ES256", kind });
		const assertion = await authenticator.authenticate(ceremony);
		await assert.doesNotReject(verifyAssertion(receive(assertion.json), expected, record), `a ${kind} credential must be accepted`);
	}
});
