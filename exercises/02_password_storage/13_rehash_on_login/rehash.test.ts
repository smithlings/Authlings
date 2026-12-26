import assert from "node:assert/strict";
import { test } from "node:test";
import { type Cost, hashPassword, login, needsUpgrade } from "./rehash.ts";

export const shipped_failure = "the upgraded record must carry the current cost";

// Small costs keep the suite fast; the idea is the same at 19 MiB.
const old: Cost = { memoryKiB: 64, passes: 1, parallelism: 1 };
const current: Cost = { memoryKiB: 128, passes: 2, parallelism: 1 };

test("a correct login with an old record verifies under the old cost", () => {
	const result = login(hashPassword("letmein2024", old), "letmein2024", current);
	assert.equal(result.ok, true, "the record's own parameters verify it, not the current ones");
});

test("a correct login upgrades an old record to the current cost", () => {
	const result = login(hashPassword("letmein2024", old), "letmein2024", current);
	assert.ok(result.upgraded, "the record must be upgraded at login: the password is in hand now and will not be again (NIST SP 800-63B-4)");
	assert.equal(result.upgraded.memoryKiB, 128, "the upgraded record must carry the current cost of 128 KiB, not the old 64 KiB");
	assert.equal(result.upgraded.passes, 2, "the upgraded record must carry the current cost of 2 passes, not the old 1");
	assert.equal(login(result.upgraded, "letmein2024", current).ok, true, "the new record verifies the same password");
	assert.equal(login(result.upgraded, "letmein2025", current).ok, false);
});

test("a wrong password never upgrades", () => {
	const result = login(hashPassword("letmein2024", old), "letmein2025", current);
	assert.equal(result.ok, false);
	assert.equal(result.upgraded, undefined, "upgrading on a wrong guess would store the guess as the password");
});

test("a record at the current cost is left alone", () => {
	const result = login(hashPassword("letmein2024", current), "letmein2024", current);
	assert.equal(result.ok, true);
	assert.equal(result.upgraded, undefined, "rewriting every record at every login is wasted work");
});

test("a record needs an upgrade only when a parameter is below the current one", () => {
	assert.equal(needsUpgrade(old, current), true);
	assert.equal(needsUpgrade(current, current), false);
	assert.equal(needsUpgrade({ memoryKiB: 256, passes: 1, parallelism: 1 }, current), true, "one weaker parameter is enough");
});

test("a stronger record is never weakened", () => {
	const stronger: Cost = { memoryKiB: 256, passes: 3, parallelism: 1 };
	assert.equal(login(hashPassword("letmein2024", stronger), "letmein2024", current).upgraded, undefined);
});
