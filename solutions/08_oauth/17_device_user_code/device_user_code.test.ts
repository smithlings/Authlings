import assert from "node:assert/strict";
import { test } from "node:test";
import { alphabet, attemptsPerCode, generateUserCode, length } from "./device_user_code.ts";

export const shipped_failure = "2^-32: guessing one code";

test("an attacker's chance to guess a code is at most 2^-32", () => {
	const space = alphabet.length ** length;
	assert.ok(
		attemptsPerCode / space <= 2 ** -32,
		`2^-32: guessing one code with ${attemptsPerCode} attempts in ${space} codes succeeds with probability ${attemptsPerCode / space} (RFC 8628 section 5.1)`,
	);
});

test("the alphabet has no repeated characters and at least two", () => {
	assert.equal(new Set(alphabet).size, alphabet.length);
	assert.ok(alphabet.length >= 2);
});

test("the alphabet has no vowels and no look-alike characters", () => {
	for (const bad of "AEIOUaeiou01lI") {
		assert.equal(alphabet.includes(bad), false, `the alphabet must not contain ${bad} (RFC 8628 section 6.1)`);
	}
});

test("a generated code has the set length and only alphabet characters", () => {
	let next = 0;
	const code = generateUserCode((max) => next++ % max);
	assert.equal(code.length, length);
	for (const character of code) assert.ok(alphabet.includes(character));
});
