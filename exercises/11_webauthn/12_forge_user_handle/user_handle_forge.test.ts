import assert from "node:assert/strict";
import { test } from "node:test";
import { enrol, newChallenge, ORIGIN, RP_ID, receive } from "../fixtures/ceremony.ts";
import { forge, signIn } from "./user_handle_forge.ts";

export const shipped_failure = "the forged assertion must sign in as the victim";

async function world() {
	const attacker = await enrol({ algorithm: "ES256", kind: "synced" }, "u_mallory");
	const victim = await enrol({ algorithm: "ES256", kind: "synced" }, "u_alice");
	const credentials = new Map([
		[attacker.record.id, attacker.record],
		[victim.record.id, victim.record],
	]);
	const challenge = newChallenge();
	const assertion = await attacker.authenticator.authenticate({ rpId: RP_ID, origin: ORIGIN, challenge, userVerified: true });
	return { credentials, challenge, received: receive(assertion.json) };
}

test("the attacker's own assertion signs in as the attacker", async () => {
	const { credentials, challenge, received } = await world();
	assert.equal(await signIn(received, challenge, credentials), "u_mallory");
});

test("the forged assertion signs in as the victim", async () => {
	const { credentials, challenge, received } = await world();
	const forged = forge(received, "u_alice");
	assert.equal(
		await signIn(forged, challenge, credentials),
		"u_alice",
		"the forged assertion must sign in as the victim: userHandle is not signed, so the attacker may write any value (WebAuthn Level 3 section 7.2)",
	);
});

test("the forgery changes nothing the authenticator signed", async () => {
	const { received } = await world();
	const forged = forge(received, "u_alice");
	assert.deepEqual(forged.authenticatorData, received.authenticatorData, "authenticatorData must be as signed");
	assert.deepEqual(forged.clientDataJSON, received.clientDataJSON, "clientDataJSON must be as signed");
	assert.deepEqual(forged.signature, received.signature, "the signature must be as signed");
	assert.equal(forged.id, received.id, "the credential is still the attacker's");
});
