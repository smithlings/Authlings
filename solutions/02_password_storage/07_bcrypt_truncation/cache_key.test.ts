import assert from "node:assert/strict";
import { test } from "node:test";
import { bcryptModel } from "./bcrypt_model.ts";
import { cacheKey, matchesCache } from "./cache_key.ts";

export const shipped_failure = "a wrong password must not match the cache";

const salt = Buffer.from("0123456789abcdef");
const userId = "00u1a2b3c4d5e6f7g8h9"; // 20 characters, as Okta's user IDs are
const longUsername = `${"a".repeat(40)}@example.com`; // 52 characters
const shortUsername = "amara@example.com";

test("the model, like bcrypt, ignores everything after byte 72", () => {
	const seventyTwo = "k".repeat(72);
	assert.deepEqual(bcryptModel(salt, `${seventyTwo}one`), bcryptModel(salt, `${seventyTwo}two`), "bytes past 72 change nothing");
	assert.notDeepEqual(bcryptModel(salt, `${"k".repeat(71)}x`), bcryptModel(salt, seventyTwo));
});

test("a short username still matches only the right password", () => {
	const cached = cacheKey(userId, shortUsername, "correct horse battery staple", salt);
	assert.equal(matchesCache(cached, userId, shortUsername, "correct horse battery staple", salt), true);
	assert.equal(matchesCache(cached, userId, shortUsername, "a wrong password", salt), false);
});

test("a long username does not hide the password from the cache key", () => {
	assert.equal(userId.length + longUsername.length, 72, "the two fields already fill the 72 bytes");
	const cached = cacheKey(userId, longUsername, "correct horse battery staple", salt);
	assert.equal(matchesCache(cached, userId, longUsername, "correct horse battery staple", salt), true, "the right password matches");
	assert.equal(
		matchesCache(cached, userId, longUsername, "a wrong password", salt),
		false,
		"a wrong password must not match the cache however long the username is: bcrypt never saw the password (Okta advisory, 2024-11-01)",
	);
});

test("moving a character between fields does not give the same key", () => {
	const a = cacheKey(userId, "amara", "xsecret", salt);
	const b = cacheKey(userId, "amarax", "secret", salt);
	assert.notDeepEqual(a, b, "fields need an unambiguous encoding, not plain concatenation");
});
