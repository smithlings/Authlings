import assert from "node:assert/strict";
import { test } from "node:test";
import { enrol, newChallenge, ORIGIN, RP_ID, receive } from "../fixtures/ceremony.ts";
import { verifyAssertion } from "./client_data_type.ts";

export const shipped_failure = "clientData.type must be webauthn.get";

const challenge = newChallenge();
const expected = { challenge, origin: ORIGIN, rpId: RP_ID, userVerification: "required" } as const;
const ceremony = { rpId: RP_ID, origin: ORIGIN, challenge, userVerified: true } as const;

test("an assertion whose clientDataJSON says webauthn.create is refused", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const assertion = await authenticator.authenticate({ ...ceremony, tamper: { type: "webauthn.create" } });
	await assert.rejects(
		verifyAssertion(receive(assertion.json), expected, record),
		"clientData.type must be webauthn.get: a signature from a registration must not sign anyone in (WebAuthn Level 3 section 7.2)",
	);
});

test("any other type string is refused too", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	for (const type of ["", "webauthn.GET", "webauthn.get ", "payment.get"]) {
		const assertion = await authenticator.authenticate({ ...ceremony, tamper: { type } });
		await assert.rejects(
			verifyAssertion(receive(assertion.json), expected, record),
			`type ${JSON.stringify(type)} must be refused (section 7.2)`,
		);
	}
});

test("a genuine sign-in is accepted", async () => {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const assertion = await authenticator.authenticate(ceremony);
	await assert.doesNotReject(verifyAssertion(receive(assertion.json), expected, record), "a genuine assertion must be accepted");
});
