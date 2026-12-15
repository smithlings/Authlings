import assert from "node:assert/strict";
import { test } from "node:test";
import { deflateRawSync } from "node:zlib";
import { decompress, MAX_PLAINTEXT_BYTES } from "./decompression_limit.ts";

export const shipped_failure = "inflating past 250,000 bytes must stop";

const zip = { alg: "dir", enc: "A256GCM", zip: "DEF" };

test("a compression bomb stops at the limit instead of filling memory", () => {
	const bomb = deflateRawSync(new Uint8Array(20_000_000));
	assert.ok(bomb.byteLength < 25_000, "the bomb is small on the wire");
	assert.throws(
		() => decompress(zip, bomb),
		RangeError,
		"inflating past 250,000 bytes must stop with a RangeError (RFC 8725bis draft -10 section 3.15, CVE-2024-33664)",
	);
});

test("a plaintext at the limit inflates", () => {
	const claims = new Uint8Array(MAX_PLAINTEXT_BYTES).fill(0x20);
	assert.equal(decompress(zip, deflateRawSync(claims)).byteLength, MAX_PLAINTEXT_BYTES, "the limit itself is allowed");
});

test("one byte over the limit is refused", () => {
	assert.throws(() => decompress(zip, deflateRawSync(new Uint8Array(MAX_PLAINTEXT_BYTES + 1))), RangeError, "the limit is an upper bound");
});

test("ordinary claims round-trip, and an uncompressed plaintext passes through", () => {
	const claims = new TextEncoder().encode(JSON.stringify({ iss: "https://as.example.com", sub: "alice" }));
	assert.deepEqual(new Uint8Array(decompress(zip, deflateRawSync(claims))), claims, "DEF is raw DEFLATE (RFC 7516 section 4.1.3)");
	assert.equal(decompress({ alg: "dir", enc: "A256GCM" }, claims), claims, "no zip header means no decompression");
});

test("an unknown zip value is refused", () => {
	assert.throws(() => decompress({ zip: "GZIP" }, new Uint8Array(4)), TypeError, 'only "DEF" is defined (RFC 7516 section 4.1.3)');
});
