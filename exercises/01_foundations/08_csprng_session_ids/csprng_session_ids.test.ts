import assert from "node:assert/strict";
import { test } from "node:test";
import { newSessionId } from "./csprng_session_ids.ts";

export const shipped_failure = "even when Math.random repeats";

test("session IDs do not come from Math.random", (t) => {
	// An attacker who has recovered Math.random's state sees it repeat: model
	// that by pinning it. IDs from the CSPRNG do not notice.
	t.mock.method(Math, "random", () => 0.5);
	assert.notEqual(
		newSessionId(),
		newSessionId(),
		"two session IDs must differ even when Math.random repeats: they must come from the CSPRNG (RFC 4086 section 6.1.3)",
	);
});

test("a session ID carries at least 128 random bits", () => {
	const id = newSessionId();
	assert.match(id, /^[A-Za-z0-9_-]+$/, "a session ID is base64url (RFC 4648 section 5)");
	const bytes = Buffer.from(id, "base64url");
	assert.equal(bytes.toString("base64url"), id, "a session ID is canonical base64url, with no padding (RFC 7515 section 2)");
	assert.ok(bytes.length >= 16, `a session ID needs at least 16 random bytes, got ${bytes.length} (RFC 6749 section 10.10)`);
});

test("ten thousand session IDs are all different", () => {
	const ids = new Set(Array.from({ length: 10_000 }, newSessionId));
	assert.equal(ids.size, 10_000, "a collision among ten thousand IDs means far fewer than 128 bits (RFC 6749 section 10.10)");
});
