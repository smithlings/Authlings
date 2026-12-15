import assert from "node:assert/strict";
import { pbkdf2Sync, randomBytes } from "node:crypto";
import { test } from "node:test";
import { MAX_PASSWORD_BYTES, type PasswordRecord, type SlowHash, verifyPassword } from "./maximum_length.ts";

export const shipped_failure = "refused before the slow hash runs";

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

test("a 64-character passphrase verifies", () => {
	const passphrase = "four words is fine but sixty four characters is more than enough";
	assert.equal([...passphrase].length, 64);
	assert.equal(
		verifyPassword(record(passphrase), passphrase, counter().hash),
		true,
		"at least 64 characters must be allowed (NIST SP 800-63B-4 section 3.1.1.2)",
	);
});

test("a password of MAX_PASSWORD_BYTES bytes verifies", () => {
	const longest = "k".repeat(MAX_PASSWORD_BYTES);
	assert.equal(verifyPassword(record(longest), longest, counter().hash), true);
});

test("a one-megabyte password is refused without hashing it", () => {
	const slow = counter();
	const huge = "A".repeat(1024 * 1024);
	assert.equal(verifyPassword(record("letmein2024"), huge, slow.hash), false);
	assert.equal(
		slow.calls(),
		0,
		"a password over MAX_PASSWORD_BYTES must be refused before the slow hash runs, or a few requests pin the CPU (CVE-2013-1443)",
	);
});

test("a password one byte over the limit is refused, not cut short", () => {
	const longest = "k".repeat(MAX_PASSWORD_BYTES);
	assert.equal(
		verifyPassword(record(longest), `${longest}x`, counter().hash),
		false,
		"the entire submitted password is verified, never a prefix of it (NIST SP 800-63B-4 section 3.1.1.2)",
	);
});

test("the limit counts UTF-8 bytes", () => {
	const slow = counter();
	const keys = "\u{1F511}".repeat(MAX_PASSWORD_BYTES / 4 + 1);
	assert.equal(verifyPassword(record("letmein2024"), keys, slow.hash), false);
	assert.equal(slow.calls(), 0, `${MAX_PASSWORD_BYTES / 4 + 1} four-byte characters are over ${MAX_PASSWORD_BYTES} bytes`);
});
