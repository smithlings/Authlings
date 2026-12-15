// The vectors are checked against node:crypto and WebCrypto, so a character
// lost or changed while copying them from the RFC fails here.
import assert from "node:assert/strict";
import { createHmac, hkdfSync } from "node:crypto";
import { test } from "node:test";
import { hmacSha256Vectors } from "./rfc4231.ts";
import { hkdfSha256Vectors } from "./rfc5869.ts";

const hex = (s: string): Buffer => Buffer.from(s, "hex");
/** WebCrypto takes bytes backed by an ArrayBuffer, which a pooled Buffer is not typed as. */
const bytes = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.fromHex(s);

test("RFC 4231 has test cases 1 to 7 in sections 4.2 to 4.8", () => {
	assert.deepEqual(
		hmacSha256Vectors.map((v) => [v.case, v.section]),
		[
			[1, "4.2"],
			[2, "4.3"],
			[3, "4.4"],
			[4, "4.5"],
			[5, "4.6"],
			[6, "4.7"],
			[7, "4.8"],
		],
	);
});

test("every RFC 4231 value is lowercase hex with whole bytes", () => {
	for (const v of hmacSha256Vectors) {
		for (const value of [v.key, v.data, v.hmacSha256]) assert.match(value, /^(?:[0-9a-f]{2})+$/, `case ${v.case}`);
	}
});

test("RFC 4231 key lengths match the byte counts the RFC prints", () => {
	// Section 4.3 (case 2) prints no count; "Jefe" is 4 bytes.
	assert.deepEqual(
		hmacSha256Vectors.map((v) => hex(v.key).length),
		[20, 4, 20, 25, 20, 131, 131],
	);
});

test("RFC 4231 data decodes to the text the RFC prints beside it", () => {
	const text = hmacSha256Vectors.map((v) => hex(v.data).toString("latin1"));
	assert.equal(text[0], "Hi There");
	assert.equal(text[1], "what do ya want for nothing?");
	assert.equal(text[2], "\xdd".repeat(50));
	assert.equal(text[3], "\xcd".repeat(50));
	assert.equal(text[4], "Test With Truncation");
	assert.equal(text[5], "Test Using Larger Than Block-Size Key - Hash Key First");
	assert.equal(
		text[6],
		"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
	);
});

test("only test case 5 is truncated, to 128 bits (RFC 4231 section 4.6)", () => {
	for (const v of hmacSha256Vectors) {
		assert.equal(v.truncated, v.case === 5);
		assert.equal(hex(v.hmacSha256).length, v.truncated ? 16 : 32, `case ${v.case}`);
	}
});

for (const v of hmacSha256Vectors) {
	test(`RFC 4231 test case ${v.case} matches node:crypto HMAC-SHA-256`, () => {
		const mac = createHmac("sha256", hex(v.key)).update(hex(v.data)).digest();
		assert.equal(mac.subarray(0, hex(v.hmacSha256).length).toString("hex"), v.hmacSha256);
	});

	test(`RFC 4231 test case ${v.case} matches WebCrypto HMAC-SHA-256`, async () => {
		const key = await crypto.subtle.importKey("raw", bytes(v.key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
		const mac = Buffer.from(await crypto.subtle.sign("HMAC", key, bytes(v.data)));
		assert.equal(mac.subarray(0, hex(v.hmacSha256).length).toString("hex"), v.hmacSha256);
	});
}

test("RFC 5869 has test cases 1 to 3 in sections A.1 to A.3", () => {
	assert.deepEqual(
		hkdfSha256Vectors.map((v) => [v.case, v.section]),
		[
			[1, "A.1"],
			[2, "A.2"],
			[3, "A.3"],
		],
	);
});

test("RFC 5869 lengths match the octet counts the RFC prints", () => {
	assert.deepEqual(
		hkdfSha256Vectors.map((v) => [
			hex(v.ikm).length,
			hex(v.salt).length,
			hex(v.info).length,
			v.length,
			hex(v.prk).length,
			hex(v.okm).length,
		]),
		[
			[22, 13, 10, 42, 32, 42],
			[80, 80, 80, 82, 32, 82],
			[22, 0, 0, 42, 32, 42],
		],
	);
});

for (const v of hkdfSha256Vectors) {
	test(`RFC 5869 test case ${v.case} PRK is HMAC-SHA-256 keyed with the salt (section 2.2)`, () => {
		// An empty salt is HashLen zero bytes; HMAC pads a short key with zeros, so both give the same PRK.
		const salt = v.salt === "" ? Buffer.alloc(32) : hex(v.salt);
		assert.equal(createHmac("sha256", salt).update(hex(v.ikm)).digest("hex"), v.prk);
	});

	test(`RFC 5869 test case ${v.case} OKM matches node:crypto hkdfSync`, () => {
		const okm = Buffer.from(hkdfSync("sha256", hex(v.ikm), hex(v.salt), hex(v.info), v.length));
		assert.equal(okm.toString("hex"), v.okm);
	});

	test(`RFC 5869 test case ${v.case} OKM matches WebCrypto HKDF`, async () => {
		const ikm = await crypto.subtle.importKey("raw", bytes(v.ikm), "HKDF", false, ["deriveBits"]);
		const bits = await crypto.subtle.deriveBits(
			{ name: "HKDF", hash: "SHA-256", salt: bytes(v.salt), info: bytes(v.info) },
			ikm,
			v.length * 8,
		);
		assert.equal(Buffer.from(bits).toString("hex"), v.okm);
	});
}
