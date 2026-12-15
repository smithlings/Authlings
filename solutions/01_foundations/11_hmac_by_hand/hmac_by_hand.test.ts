import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import { test } from "node:test";
import { hmacSha256Vectors } from "#kit/vectors/rfc4231.ts";
import { hmacSha256 } from "./hmac_by_hand.ts";

export const shipped_failure = "keys longer than 64 bytes are hashed first";

const fromHex = (hex: string): Uint8Array => Uint8Array.from(Buffer.from(hex, "hex"));
const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

function check(vectors: typeof hmacSha256Vectors, why: string): void {
	for (const v of vectors) {
		const mac = toHex(hmacSha256(fromHex(v.key), fromHex(v.data)));
		const want = v.truncated ? mac.slice(0, v.hmacSha256.length) : mac;
		assert.equal(want, v.hmacSha256, `RFC 4231 test case ${v.case} (section ${v.section}): ${why}`);
	}
}

test("keys of 64 bytes or fewer match the RFC 4231 test cases", () => {
	check(
		hmacSha256Vectors.filter((v) => v.key.length / 2 <= 64),
		"the key is padded with zeros to the block size (RFC 2104 section 2)",
	);
});

test("keys longer than 64 bytes are hashed first", () => {
	const long = hmacSha256Vectors.filter((v) => v.key.length / 2 > 64);
	assert.ok(long.length >= 2, "RFC 4231 has two long-key cases");
	check(long, "keys longer than 64 bytes are hashed first (RFC 2104 section 3)");
});

test("a long key is not the same as its first 64 bytes", () => {
	const message = new TextEncoder().encode("session=alice");
	const a = Buffer.concat([Buffer.alloc(64, 1), Buffer.from("tail one")]);
	const b = Buffer.concat([Buffer.alloc(64, 1), Buffer.from("tail two")]);
	assert.notEqual(
		toHex(hmacSha256(a, message)),
		toHex(hmacSha256(b, message)),
		"keys that differ after byte 64 must sign differently (RFC 2104 section 3)",
	);
});

test("random keys and messages agree with node:crypto", () => {
	for (const keyLength of [0, 1, 32, 63, 64, 65, 100, 128, 200]) {
		const key = randomBytes(keyLength);
		const message = randomBytes(keyLength * 3 + 1);
		assert.equal(
			toHex(hmacSha256(key, message)),
			createHmac("sha256", key).update(message).digest("hex"),
			`a ${keyLength}-byte key gives the same MAC as createHmac (RFC 2104)`,
		);
	}
});
