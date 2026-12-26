import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { hashPassword, login, type Peppers, unusedKeys } from "./rotate.ts";

export const shipped_failure = "verify with the key the record's keyid names";

const k1 = randomBytes(32);
const k2 = randomBytes(32);
const before: Peppers = { current: "k1", keys: new Map([["k1", k1]]) };
const rotated: Peppers = {
	current: "k2",
	keys: new Map([
		["k1", k1],
		["k2", k2],
	]),
};
const retired: Peppers = { current: "k2", keys: new Map([["k2", k2]]) };

test("a record made before the rotation still logs in, with no reset", () => {
	const record = hashPassword("correct horse battery staple", before);
	assert.equal(record.keyid, "k1");
	const result = login(record, "correct horse battery staple", rotated);
	assert.equal(result.ok, true, "verify with the key the record's keyid names, not the current one (C2SP phc-strings, Argon2 keyid)");
});

test("that login moves the record to the current key", () => {
	const result = login(hashPassword("letmein2024", before), "letmein2024", rotated);
	assert.equal(result.upgraded?.keyid, "k2", "the password is in hand, so hash it again under the current pepper");
	assert.ok(result.upgraded);
	assert.equal(login(result.upgraded, "letmein2024", rotated).ok, true);
	assert.equal(login(result.upgraded, "letmein2024", rotated).upgraded, undefined, "a record on the current key is left alone");
});

test("a wrong password neither logs in nor upgrades", () => {
	const result = login(hashPassword("letmein2024", before), "letmein2025", rotated);
	assert.equal(result.ok, false);
	assert.equal(result.upgraded, undefined);
});

test("a record whose key was retired is refused, not tried with another key", () => {
	const record = hashPassword("letmein2024", before);
	assert.equal(login(record, "letmein2024", retired).ok, false, "an unknown keyid fails closed");
	// A forged keyid must not make the verifier fall back to the current key.
	const forged = { ...hashPassword("letmein2024", retired), keyid: "k0" };
	assert.equal(login(forged, "letmein2024", retired).ok, false);
});

test("a key no record names can be retired", () => {
	const records = [hashPassword("a passphrase", before), hashPassword("another passphrase", rotated)];
	assert.deepEqual(unusedKeys(records, rotated), []);
	const upgraded = login(records[0] as (typeof records)[number], "a passphrase", rotated).upgraded;
	assert.ok(upgraded);
	assert.deepEqual(unusedKeys([upgraded, records[1] as (typeof records)[number]], rotated), ["k1"]);
});
