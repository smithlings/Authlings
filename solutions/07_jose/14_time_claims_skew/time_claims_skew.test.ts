import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { seconds, start } from "../fixtures/tokens.ts";
import { isCurrent } from "./time_claims_skew.ts";

export const shipped_failure = "a token that expired two minutes ago must be refused";

const exp = seconds(start) + 600;

test("a token that expired two minutes ago is refused", () => {
	const clock = createClock(start);
	clock.set((exp + 120) * 1000);
	assert.equal(
		isCurrent({ exp }, clock.now),
		false,
		"a token that expired two minutes ago must be refused: leeway is a few seconds of skew, in the unit of exp (RFC 7519 section 4.1.4)",
	);
});

test("a token that expired 30 seconds ago is inside the leeway", () => {
	const clock = createClock((exp + 30) * 1000);
	assert.equal(isCurrent({ exp }, clock.now), true, "a little skew is tolerated (RFC 7519 section 4.1.4)");
});

test("a token that is not valid for another two minutes is refused", () => {
	const clock = createClock(start);
	assert.equal(
		isCurrent({ exp, nbf: seconds(start) + 120 }, clock.now),
		false,
		"nbf two minutes ahead is outside the leeway (RFC 7519 section 4.1.5)",
	);
	assert.equal(isCurrent({ exp, nbf: seconds(start) + 30 }, clock.now), true, "nbf 30 seconds ahead is inside the leeway");
});

test("a token issued two minutes in the future is refused", () => {
	const clock = createClock(start);
	assert.equal(
		isCurrent({ exp, iat: seconds(start) + 120 }, clock.now),
		false,
		"iat two minutes ahead is outside the leeway (RFC 7519 section 4.1.6)",
	);
});

test("a fresh token is accepted and a token without exp is refused", () => {
	const clock = createClock(start);
	assert.equal(isCurrent({ exp, iat: seconds(start) }, clock.now), true, "a token inside its lifetime is current");
	assert.equal(isCurrent({ iat: seconds(start) }, clock.now), false, "a token that never expires is refused here");
});
