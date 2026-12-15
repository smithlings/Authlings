import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { test } from "node:test";
import { derive, hashPassword, type Pepper, verifyPassword } from "./pepper.ts";

export const shipped_failure = "the database alone must not be enough";

const pepper: Pepper = { id: "2026-12", key: randomBytes(32) };
const md5Hex = (text: string): string => createHash("md5").update(text, "utf8").digest("hex");

test("a record verifies the right password with the pepper and refuses another", () => {
	const record = hashPassword("correct horse battery staple", pepper);
	assert.equal(record.keyid, "2026-12", "the record names the key that made it");
	assert.equal(verifyPassword(record, "correct horse battery staple", pepper), true);
	assert.equal(verifyPassword(record, "correct horse battery stapler", pepper), false);
});

test("the database alone is not enough to test a guess", () => {
	const record = hashPassword("correct horse battery staple", pepper);
	const guessWithoutPepper = derive("correct horse battery staple", record.salt);
	assert.notDeepEqual(
		guessWithoutPepper,
		record.hash,
		"the database alone must not be enough to test a guess: the right password hashed without the secret must not match (NIST SP 800-63B-4, RFC 9106 section 3.1)",
	);
});

test("a different pepper gives a different hash", () => {
	const other: Pepper = { id: "2026-12", key: randomBytes(32) };
	const record = hashPassword("letmein2024", pepper);
	assert.equal(verifyPassword(record, "letmein2024", other), false, "the same id with another key is not the same pepper");
});

test("shucking a wrapped MD5 fails without the pepper", () => {
	// The legacy MD5 is wrapped as in exercise 14, now with the pepper.
	const wrapped = hashPassword(md5Hex("correct horse battery staple"), pepper);
	const otherBreach = ["letmein2024", "correct horse battery staple"].map(md5Hex);
	const shucked = otherBreach.find((md5) => derive(md5, wrapped.salt).equals(wrapped.hash));
	assert.equal(
		shucked,
		undefined,
		"a leaked MD5 cannot be tested against a record without the key (OWASP Password Storage Cheat Sheet, pepper)",
	);
});
