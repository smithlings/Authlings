import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { seconds, start } from "../fixtures/tokens.ts";
import { isCurrent } from "./nan_clock_fails_open.ts";

export const shipped_failure = "a NaN clock must refuse every token";

const exp = seconds(start) + 600;

test("a clock that returns NaN refuses every token", () => {
	for (const broken of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
		assert.equal(
			isCurrent({ exp }, () => broken),
			false,
			`a NaN clock must refuse every token, and so must ${broken}: a comparison with NaN is false (RFC 7519 section 4.1.4)`,
		);
	}
});

test("a time claim that is not a finite number refuses the token", () => {
	const clock = createClock(start);
	for (const bad of [Number.NaN, Number.POSITIVE_INFINITY]) {
		assert.equal(isCurrent({ exp: bad }, clock.now), false, `exp ${bad} must be refused: it says nothing about when the token ends`);
		assert.equal(isCurrent({ exp, nbf: bad }, clock.now), false, `nbf ${bad} must be refused: it says nothing about when the token starts`);
	}
});

test("a token inside its lifetime is accepted, and an expired one is refused", () => {
	const clock = createClock(start);
	assert.equal(isCurrent({ exp, nbf: seconds(start) - 10 }, clock.now), true, "a current token is accepted");
	clock.advance(601_000);
	assert.equal(isCurrent({ exp }, clock.now), false, "an expired token is refused (RFC 7519 section 4.1.4)");
});
