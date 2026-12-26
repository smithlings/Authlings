import assert from "node:assert/strict";
import { test } from "node:test";
import { argon2Hash } from "./argon2id.ts";

export const shipped_failure = "RFC 9106 section 5.3";

// RFC 9106 section 5.3 (Argon2id): P = 32 bytes of 0x01, S = 16 of 0x02,
// K = 8 of 0x03, X = 12 of 0x04; m = 32 KiB, t = 3, p = 4, tag length 32.
const section53 = "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659";

test("the RFC 9106 section 5.3 test vector", () => {
	const tag = argon2Hash(
		Buffer.alloc(32, 1),
		Buffer.alloc(16, 2),
		{ memoryKiB: 32, passes: 3, parallelism: 4 },
		{ secret: Buffer.alloc(8, 3), associatedData: Buffer.alloc(12, 4) },
	);
	assert.equal(
		tag.toString("hex"),
		section53,
		"Argon2id must give the tag of RFC 9106 section 5.3, which differs from the Argon2d (5.1) and Argon2i (5.2) tags",
	);
});

test("the tag has the length asked for", () => {
	const cost = { memoryKiB: 64, passes: 1, parallelism: 1 };
	assert.equal(argon2Hash(Buffer.from("letmein2024"), Buffer.alloc(16, 7), cost).length, 32);
	assert.equal(argon2Hash(Buffer.from("letmein2024"), Buffer.alloc(16, 7), cost, { tagLength: 16 }).length, 16);
});

test("the secret changes the tag", () => {
	const cost = { memoryKiB: 64, passes: 1, parallelism: 1 };
	const plain = argon2Hash(Buffer.from("letmein2024"), Buffer.alloc(16, 7), cost);
	const peppered = argon2Hash(Buffer.from("letmein2024"), Buffer.alloc(16, 7), cost, { secret: Buffer.from("pepper") });
	assert.notDeepEqual(plain, peppered);
});
