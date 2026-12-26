import assert from "node:assert/strict";
import { test } from "node:test";
import { enrol, ORIGIN, RP_ID, receive } from "../fixtures/ceremony.ts";
import { createChallengeStore, signIn } from "./challenge_single_use.ts";

export const shipped_failure = "a challenge must be used once";

async function setup() {
	const { authenticator, record } = await enrol({ algorithm: "ES256", kind: "synced" });
	const store = createChallengeStore();
	const context = { store, record, origin: ORIGIN, rpId: RP_ID };
	const challenge = store.issue("session-1");
	const assertion = await authenticator.authenticate({ rpId: RP_ID, origin: ORIGIN, challenge, userVerified: true });
	return { context, received: receive(assertion.json), store };
}

test("a captured assertion is refused the second time it is sent", async () => {
	const { context, received } = await setup();
	await signIn("session-1", received, context);
	await assert.rejects(
		signIn("session-1", received, context),
		"a challenge must be used once: the replayed assertion is valid, so the server must have forgotten the challenge (WebAuthn Level 3 section 13.4.3)",
	);
});

test("a failed attempt also uses the challenge up", async () => {
	const { context, received } = await setup();
	await assert.rejects(signIn("session-1", { ...received, signature: new Uint8Array(64) }, context));
	await assert.rejects(
		signIn("session-1", received, context),
		"a challenge must be used once, whether the attempt passed or failed (section 13.4.3)",
	);
});

test("a session with no issued challenge is refused", async () => {
	const { context, received } = await setup();
	await assert.rejects(signIn("session-2", received, context), "no challenge was issued for session-2");
});

test("the first sign-in with a fresh challenge is accepted", async () => {
	const { context, received } = await setup();
	await assert.doesNotReject(signIn("session-1", received, context), "the first sign-in must be accepted");
});
