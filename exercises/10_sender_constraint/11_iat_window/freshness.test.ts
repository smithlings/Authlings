import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { checkIat } from "./freshness.ts";

export const shipped_failure = "a proof dated tomorrow must be refused";

const T0 = 1_800_000_000_000;
const t0 = T0 / 1000;

test("a proof dated a day ahead is refused", () => {
	const clock = createClock(T0);
	assert.throws(
		() => checkIat(t0 + 86_400, clock.now),
		"a proof dated tomorrow must be refused: it was made in advance (RFC 9449 section 11.2)",
	);
});

test("a client clock up to 5 seconds ahead is forgiven, and 6 is not", () => {
	const clock = createClock(T0);
	assert.doesNotThrow(() => checkIat(t0 + 5, clock.now), "5 seconds ahead is inside this chapter's skew allowance (RFC 9449 section 11.1)");
	assert.throws(() => checkIat(t0 + 6, clock.now), "6 seconds ahead is outside it");
});

test("a proof up to 60 seconds old is accepted, and 61 is not", () => {
	const clock = createClock(T0);
	clock.advance(60_000);
	assert.doesNotThrow(() => checkIat(t0, clock.now), "a 60 second old proof is inside the window");
	clock.advance(1_000);
	assert.throws(() => checkIat(t0, clock.now), "a 61 second old proof must be refused (RFC 9449 section 11.1)");
});

test("an iat that is not a number is refused", () => {
	const clock = createClock(T0);
	for (const iat of [undefined, "1800000000", Number.NaN, Number.POSITIVE_INFINITY]) {
		assert.throws(() => checkIat(iat, clock.now), `iat ${String(iat)} must be refused: NaN makes every comparison false`);
	}
});
