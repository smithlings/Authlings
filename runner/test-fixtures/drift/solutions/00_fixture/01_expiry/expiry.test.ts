import assert from "node:assert/strict";
import { test } from "node:test";
import { isExpired } from "./expiry.ts";

export const shipped_failure = "refused at the instant exp names";

test("a token is refused at the instant its exp names", () => {
	assert.equal(isExpired(1_700_000_000, 1_700_000_000), true, "a token is refused at the instant exp names (RFC 7519 section 4.1.4)");
});

test("a token is accepted one second before exp", () => {
	assert.equal(isExpired(1_700_000_000, 1_699_999_999), false, "a token is valid until exp (RFC 7519 section 4.1.4)");
});

test("one more", () => {});
