import assert from "node:assert/strict";
import { pbkdf2Sync, randomBytes } from "node:crypto";
import { test } from "node:test";
import { login, type PasswordRecord, type SlowHash } from "./verify.ts";

export const shipped_failure = "an unknown user must cost one hash";

function counter(): { hash: SlowHash; calls: () => number } {
	let calls = 0;
	return {
		hash: (password, salt) => {
			calls++;
			return pbkdf2Sync(password, salt, 1_000, 32, "sha256");
		},
		calls: () => calls,
	};
}

function record(password: string): PasswordRecord {
	const salt = randomBytes(16);
	return { salt, hash: pbkdf2Sync(password, salt, 1_000, 32, "sha256") };
}

const users = new Map([["amara@example.com", record("correct horse battery staple")]]);

test("the right password logs a known user in, the wrong one does not", () => {
	assert.equal(login(users, "amara@example.com", "correct horse battery staple", counter().hash), true);
	assert.equal(login(users, "amara@example.com", "letmein2024", counter().hash), false);
});

test("an unknown user is refused whatever the password", () => {
	assert.equal(login(users, "nobody@example.com", "correct horse battery staple", counter().hash), false);
	assert.equal(login(users, "nobody@example.com", "", counter().hash), false);
});

test("a known user costs one hash, and so does an unknown one", () => {
	const known = counter();
	login(users, "amara@example.com", "letmein2024", known.hash);
	const unknown = counter();
	login(users, "nobody@example.com", "letmein2024", unknown.hash);
	assert.equal(known.calls(), 1);
	assert.equal(
		unknown.calls(),
		1,
		"an unknown user must cost one hash like a known one, or the response time lists the accounts (OWASP Authentication Cheat Sheet)",
	);
});
