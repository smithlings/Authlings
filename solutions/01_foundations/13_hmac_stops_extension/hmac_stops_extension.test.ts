import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import { test } from "node:test";
import { extend } from "./extension.ts";
import { signLink, verifyLink } from "./hmac_stops_extension.ts";

export const shipped_failure = "length extension must not verify";

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

test("a length-extended link must not verify, whatever length the attacker guesses for the secret", () => {
	const secret = randomBytes(16);
	const message = utf8("file=report.pdf&user=alice");
	const tag = signLink(secret, message);
	for (let guess = 1; guess <= 64; guess++) {
		const forged = extend(message, tag, guess, "&user=admin");
		assert.equal(
			verifyLink(secret, forged.message, forged.tag),
			false,
			`length extension must not verify (guessing a ${guess}-byte secret): HMAC hides the hash state (RFC 2104 section 2)`,
		);
	}
});

test("the tag is HMAC-SHA-256, in hex", () => {
	const secret = randomBytes(32);
	const message = utf8("file=report.pdf&user=alice");
	assert.equal(
		signLink(secret, message),
		createHmac("sha256", secret).update(message).digest("hex"),
		"HS256 is HMAC with SHA-256 (RFC 7518 section 3.2)",
	);
});

test("a valid link verifies and a changed one does not", () => {
	const secret = randomBytes(32);
	const message = utf8("file=report.pdf&user=alice");
	const tag = signLink(secret, message);
	assert.equal(verifyLink(secret, message, tag), true, "the signed message verifies");
	assert.equal(verifyLink(secret, utf8("file=report.pdf&user=bob"), tag), false, "a changed message is refused");
	assert.equal(verifyLink(secret, message, ""), false, "an empty tag is refused");
});
