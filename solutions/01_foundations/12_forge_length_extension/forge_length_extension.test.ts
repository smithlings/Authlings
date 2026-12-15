import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { test } from "node:test";
import { extend, parseQuery, signLink, verifyLink } from "./forge_length_extension.ts";
import { padding, sha256 } from "./sha256.ts";

export const shipped_failure = "the extended link must verify";

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

test("the bundled sha256 agrees with node:crypto", () => {
	for (const length of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000]) {
		const data = randomBytes(length);
		assert.equal(Buffer.from(sha256(data)).toString("hex"), createHash("sha256").update(data).digest("hex"), `sha256 of ${length} bytes`);
	}
	assert.equal(padding(3).length, 61, "3 bytes pad to one 64-byte block (FIPS 180-4 section 5.1.1)");
});

test("the extended link must verify without the secret", () => {
	for (const secretLength of [8, 16, 31, 40]) {
		const secret = randomBytes(secretLength);
		const message = utf8("file=report.pdf&user=alice");
		const tag = signLink(secret, message);
		const forged = extend(message, tag, secretLength, "&user=admin");
		assert.equal(
			verifyLink(secret, forged.message, forged.tag),
			true,
			`the extended link must verify for a ${secretLength}-byte secret: sha256(secret + message) leaks the hash state (FIPS 180-4 section 5.1.1)`,
		);
	}
});

test("the forged link starts with the signed message and means something else", () => {
	const secret = randomBytes(16);
	const message = utf8("file=report.pdf&user=alice");
	const forged = extend(message, signLink(secret, message), 16, "&user=admin");
	assert.deepEqual(forged.message.subarray(0, message.length), message, "the signed message is a prefix of the forgery");
	assert.equal(parseQuery(forged.message).get("user"), "admin", "the server reads the appended parameter, so alice's link now says admin");
	assert.equal(parseQuery(message).get("user"), "alice");
});
