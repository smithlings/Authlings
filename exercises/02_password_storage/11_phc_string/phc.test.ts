import assert from "node:assert/strict";
import { argon2Sync } from "node:crypto";
import { test } from "node:test";
import { encode, parse } from "./phc.ts";

export const shipped_failure = "padding";

// The example in C2SP phc-strings: password "hunter2", secret "pepper".
const c2sp = "$argon2id$v=19$m=65536,t=2,p=1$gZiV/M1gPc22ElAH/Jh1Hw$CWOrkoo7oJBQ/iyh7uJ0LO2aLEfrHwTWllSAxT0zRno";
const salt = Buffer.from("gZiV/M1gPc22ElAH/Jh1Hw", "base64");
const hash = argon2Sync("argon2id", {
	message: "hunter2",
	nonce: salt,
	secret: Buffer.from("pepper"),
	memory: 65_536,
	passes: 2,
	parallelism: 1,
	tagLength: 32,
});

test("encode gives the C2SP example byte for byte", () => {
	assert.equal(
		encode({ memoryKiB: 65_536, passes: 2, parallelism: 1, salt, hash }),
		c2sp,
		"the B64 of a PHC string has no padding: a 16-byte salt is 22 characters, a 32-byte hash 43 (C2SP phc-strings, B64)",
	);
});

test("parse reads the example back", () => {
	const record = parse(c2sp);
	assert.deepEqual([record.memoryKiB, record.passes, record.parallelism], [65_536, 2, 1]);
	assert.deepEqual(record.salt, salt);
	assert.deepEqual(record.hash, hash);
});

test("a record survives encode and parse", () => {
	const record = { memoryKiB: 64, passes: 1, parallelism: 1, salt: Buffer.alloc(16, 9), hash: Buffer.alloc(32, 5) };
	assert.deepEqual(parse(encode(record)), record);
});

test("a string with padding from elsewhere is refused", () => {
	const padded = "$argon2id$v=19$m=65536,t=2,p=1$gZiV/M1gPc22ElAH/Jh1Hw==$CWOrkoo7oJBQ/iyh7uJ0LO2aLEfrHwTWllSAxT0zRno=";
	assert.throws(() => parse(padded), RangeError, "the padding `=` signs are omitted in a PHC string (C2SP phc-strings)");
});

test("parameters out of m,t,p order are refused", () => {
	assert.throws(
		() => parse("$argon2id$v=19$t=2,m=65536,p=1$gZiV/M1gPc22ElAH/Jh1Hw$CWOrkoo7oJBQ/iyh7uJ0LO2aLEfrHwTWllSAxT0zRno"),
		RangeError,
	);
});
