import assert from "node:assert/strict";
import { test } from "node:test";
import { derive, hashPassword, verifyPassword } from "./salt.ts";

export const shipped_failure = "the same password must give different records";

test("a record verifies its own password and refuses another", () => {
	const record = hashPassword("correct horse battery staple");
	assert.equal(verifyPassword(record, "correct horse battery staple"), true);
	assert.equal(verifyPassword(record, "correct horse battery stapler"), false);
});

test("two users with one password get different records", () => {
	const amara = hashPassword("letmein2024");
	const chen = hashPassword("letmein2024");
	assert.notDeepEqual(
		amara.hash,
		chen.hash,
		"the same password must give different records, or the leak shows who shares a password (NIST SP 800-63B-4 section 3.1.1.2)",
	);
	assert.notDeepEqual(amara.salt, chen.salt, "each record needs its own salt");
});

test("the salt is 16 bytes, the length RFC 9106 section 4 recommends", () => {
	assert.equal(hashPassword("letmein2024").salt.length, 16, "a 128-bit salt (RFC 9106 section 4)");
});

test("a guess hashed with one user's salt tells the attacker nothing about another user", () => {
	const amara = hashPassword("letmein2024");
	const chen = hashPassword("letmein2024");
	const guessForAmara = derive("letmein2024", amara.salt);
	assert.deepEqual(guessForAmara, amara.hash);
	assert.notDeepEqual(guessForAmara, chen.hash, "a guess must be hashed again for every salt");
});
