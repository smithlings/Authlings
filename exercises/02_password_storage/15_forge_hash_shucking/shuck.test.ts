import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { test } from "node:test";
import { derive, shuck } from "./shuck.ts";

export const shipped_failure = "the inner MD5 must be shucked";

const md5Hex = (text: string): string => createHash("md5").update(text, "utf8").digest("hex");

// The victim's wrapped record, and MD5s from some other site's breach.
const salt = randomBytes(16);
const victim = { salt, hash: derive(md5Hex("correct horse battery staple"), salt) };
const otherBreach = ["letmein2024", "qwerty", "iloveyou", "correct horse battery staple", "hunter2"].map(md5Hex);

test("the MD5 inside a wrapped record is found in another breach", () => {
	assert.equal(
		shuck(victim, otherBreach, derive),
		md5Hex("correct horse battery staple"),
		"the inner MD5 must be shucked from the leaked list: wrapping did not hide it (OWASP Password Storage Cheat Sheet, password shucking)",
	);
});

test("one Argon2id per leaked hash and no password guesses", () => {
	let calls = 0;
	shuck(victim, otherBreach, (md5, saltBytes) => {
		calls++;
		return derive(md5, saltBytes);
	});
	assert.ok(calls <= otherBreach.length, `${calls} derivations for ${otherBreach.length} leaked hashes`);
});

test("a leak that does not hold the MD5 shucks nothing", () => {
	assert.equal(shuck(victim, ["letmein2024", "qwerty"].map(md5Hex), derive), undefined);
	assert.equal(shuck(victim, [], derive), undefined);
});

test("the shucked MD5 then falls to a fast wordlist attack", () => {
	const inner = shuck(victim, otherBreach, derive);
	assert.ok(inner, "shucked");
	const cracked = ["123456", "password", "correct horse battery staple"].find((word) => md5Hex(word) === inner);
	assert.equal(cracked, "correct horse battery staple");
});
