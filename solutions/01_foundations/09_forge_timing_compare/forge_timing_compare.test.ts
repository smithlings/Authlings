import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { forgeTag, TagVerifier } from "./forge_timing_compare.ts";

export const shipped_failure = "the forged tag must verify";

test("a tag is recovered byte by byte from the time each guess takes", () => {
	const clock = createClock(1_765_000_000_000);
	const verifier = new TagVerifier(randomBytes(32), clock);
	const message = "account=alice&action=export";
	const forged = forgeTag(verifier, clock, message);
	assert.equal(
		verifier.verify(message, forged),
		true,
		"the forged tag must verify: an early-exit compare leaks how many leading bytes are right (RFC 7518 section 3.2)",
	);
});

test("the recovered tag is the server's HMAC, without the key", () => {
	const key = randomBytes(32);
	const clock = createClock(1_765_000_000_000);
	const message = "account=bob&action=delete";
	const forged = forgeTag(new TagVerifier(key, clock), clock, message);
	assert.deepEqual(Buffer.from(forged), createHmac("sha256", key).update(message).digest(), "timing alone gives away the whole MAC");
});
