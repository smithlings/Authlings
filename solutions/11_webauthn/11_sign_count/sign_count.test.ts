import assert from "node:assert/strict";
import { test } from "node:test";
import { parseAuthenticatorData } from "#kit/authenticator.ts";
import { enrol, newChallenge, ORIGIN, RP_ID } from "../fixtures/ceremony.ts";
import { checkSignCount } from "./sign_count.ts";

export const shipped_failure = "a synced passkey that reports signCount 0 every time must not be flagged";

const ceremony = { rpId: RP_ID, origin: ORIGIN, challenge: newChallenge(), userVerified: true } as const;

test("a synced passkey that reports 0 every time is never flagged", async () => {
	const { authenticator } = await enrol({ algorithm: "ES256", kind: "synced" });
	let stored = 0;
	for (let i = 0; i < 3; i++) {
		const reported = parseAuthenticatorData((await authenticator.authenticate(ceremony)).authenticatorData).signCount;
		assert.equal(
			checkSignCount(stored, reported),
			"ok",
			"a synced passkey that reports signCount 0 every time must not be flagged: 0 against 0 is no clone signal (WebAuthn Level 3 section 6.1.1)",
		);
		stored = reported;
	}
});

test("a security key that counts up is accepted each time", async () => {
	const { authenticator } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	let stored = 0;
	for (let i = 0; i < 3; i++) {
		const reported = parseAuthenticatorData((await authenticator.authenticate(ceremony)).authenticatorData).signCount;
		assert.equal(checkSignCount(stored, reported), "ok", `signCount ${reported} above ${stored} must be accepted`);
		stored = reported;
	}
});

test("a cloned security key that repeats a count is flagged", async () => {
	const { authenticator } = await enrol({ algorithm: "ES256", kind: "device-bound" });
	const copy = authenticator.clone();
	const original = parseAuthenticatorData((await authenticator.authenticate(ceremony)).authenticatorData).signCount;
	const repeated = parseAuthenticatorData((await copy.authenticate(ceremony)).authenticatorData).signCount;
	assert.equal(repeated, original, "the clone starts from the same count");
	assert.equal(checkSignCount(original, repeated), "clone suspected", "a count equal to the stored one must be flagged (section 6.1.1)");
});

test("a count that goes down, or falls to 0 after counting, is flagged", () => {
	assert.equal(checkSignCount(7, 3), "clone suspected", "a lower count must be flagged");
	assert.equal(checkSignCount(5, 0), "clone suspected", "0 after a non-zero stored count must be flagged");
	assert.equal(checkSignCount(0, 1), "ok", "the first count above a stored 0 is accepted");
});
