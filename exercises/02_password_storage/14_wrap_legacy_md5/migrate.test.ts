import assert from "node:assert/strict";
import { test } from "node:test";
import { login, md5Hex, migrate } from "./migrate.ts";

export const shipped_failure = "the MD5 must not stay in the record";

const legacy = { username: "amara@example.com", md5: md5Hex("letmein2024") };

test("a migrated record holds no MD5", () => {
	const wrapped = migrate(legacy);
	assert.equal(
		JSON.stringify(wrapped).includes(legacy.md5),
		false,
		"the MD5 must not stay in the record: wrapping it in Argon2id protects nothing while the fast hash sits next to it (OWASP Password Storage Cheat Sheet, Upgrade Method Two)",
	);
	assert.deepEqual(Object.keys(wrapped).sort(), ["hash", "kind", "salt", "username"]);
});

test("the right password logs in against a wrapped record and the wrong one does not", () => {
	const wrapped = migrate(legacy);
	assert.equal(login(wrapped, "letmein2024").ok, true);
	assert.equal(login(wrapped, "letmein2025").ok, false);
});

test("the first login replaces the wrapped record with a direct hash", () => {
	const result = login(migrate(legacy), "letmein2024");
	assert.ok(result.upgraded, "a correct login hands back a direct record");
	assert.equal(result.upgraded.kind, "argon2id");
	assert.equal(JSON.stringify(result.upgraded).includes(legacy.md5), false);
	assert.equal(login(result.upgraded, "letmein2024").ok, true);
	assert.equal(login(result.upgraded, md5Hex("letmein2024")).ok, false, "the MD5 is not the password of a direct record");
});

test("a wrong password does not replace anything", () => {
	assert.equal(login(migrate(legacy), "letmein2025").upgraded, undefined);
});
