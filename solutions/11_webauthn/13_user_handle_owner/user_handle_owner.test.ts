import assert from "node:assert/strict";
import { test } from "node:test";
import { enrol, newChallenge, ORIGIN, RP_ID, receive } from "../fixtures/ceremony.ts";
import { signIn } from "./user_handle_owner.ts";

export const shipped_failure = "a userHandle that is not the credential's owner must be refused";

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

test("a userHandle swapped for the victim's is refused", async () => {
	const { credentials, challenge, received } = await world();
	const forged = { ...received, userHandle: new TextEncoder().encode("u_alice") };
	await assert.rejects(
		signIn(forged, challenge, credentials),
		"a userHandle that is not the credential's owner must be refused: it is not signed (WebAuthn Level 3 section 7.2)",
	);
});

test("a response with no userHandle is refused when the user was not identified first", async () => {
	const { credentials, challenge, received } = await world();
	await assert.rejects(
		signIn({ ...received, userHandle: undefined }, challenge, credentials),
		"the userHandle must be present (section 7.2)",
	);
});

test("the owner's own assertion signs in as the owner", async () => {
	const { credentials, challenge, received } = await world();
	assert.equal(await signIn(received, challenge, credentials), "u_mallory");
});
