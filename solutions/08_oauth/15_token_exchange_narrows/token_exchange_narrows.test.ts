import assert from "node:assert/strict";
import { test } from "node:test";
import { exchange } from "./token_exchange_narrows.ts";

export const shipped_failure = "invalid_scope: orders:write";

const subject = { sub: "user-4711", scope: ["orders:read", "profile"] };

test("a request for a scope the subject token has is granted", () => {
	assert.deepEqual(exchange(subject, "orders:read"), { scope: ["orders:read"] });
});

test("a request with no scope keeps the subject's scope", () => {
	assert.deepEqual(exchange(subject, undefined), { scope: ["orders:read", "profile"] });
});

test("a request for a scope the subject token lacks is invalid_scope", () => {
	assert.deepEqual(
		exchange(subject, "orders:write"),
		{ error: "invalid_scope" },
		"invalid_scope: orders:write was never granted to the subject token, so an exchange must not add it (RFC 6749 section 6, RFC 8693 section 5)",
	);
});

test("one extra scope among allowed ones refuses the whole request", () => {
	assert.deepEqual(exchange(subject, "orders:read orders:write"), { error: "invalid_scope" });
});
