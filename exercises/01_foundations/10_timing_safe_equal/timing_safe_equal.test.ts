import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";
import { tokensMatch } from "./timing_safe_equal.ts";

export const shipped_failure = "must call crypto.timingSafeEqual";

const stored = "7f3a9c1e5b2d4086a1c3e5f70912b4d6";

test("every comparison goes through crypto.timingSafeEqual, whatever the lengths", (t) => {
	const spy = t.mock.method(crypto, "timingSafeEqual");
	let expected = 0;
	for (const length of [0, 1, 15, stored.length, 33, 500]) {
		tokensMatch("a".repeat(length), stored);
		expected++;
		assert.equal(
			spy.mock.callCount(),
			expected,
			`a presented token of ${length} characters must call crypto.timingSafeEqual (RFC 7518 section 3.2)`,
		);
	}
});

test("a different length is an ordinary mismatch, not an error", () => {
	assert.equal(tokensMatch("", stored), false, "an empty token is refused, not thrown at");
	assert.equal(tokensMatch(`${stored}0`, stored), false, "a longer token is refused, not thrown at");
	assert.equal(tokensMatch(stored.slice(1), stored), false, "a shorter token is refused, not thrown at");
});

test("only the stored token matches", () => {
	assert.equal(tokensMatch(stored, stored), true, "the stored token matches itself");
	assert.equal(tokensMatch(`${stored.slice(0, -1)}7`, stored), false, "a token that differs in the last character is refused");
	assert.equal(tokensMatch(stored.toUpperCase(), stored), false, "comparison is case-sensitive");
});
