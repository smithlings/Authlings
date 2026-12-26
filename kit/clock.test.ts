import assert from "node:assert/strict";
import { test } from "node:test";
import * as fc from "fast-check";
import { createClock } from "./clock.ts";

const start = Date.UTC(2026, 0, 1);
const refusals = [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -1, 0.5, Number.MAX_SAFE_INTEGER + 1];

test("a new clock reads its start time", () => {
	assert.equal(createClock(start).now(), 1_767_225_600_000);
});

test("a clock does not move on its own", () => {
	const clock = createClock(start);
	clock.now();
	assert.equal(clock.now(), start);
});

test("the start may be 0 and may be the largest safe integer", () => {
	assert.equal(createClock(0).now(), 0);
	assert.equal(createClock(Number.MAX_SAFE_INTEGER).now(), Number.MAX_SAFE_INTEGER);
});

test("a start that is NaN, infinite, negative, fractional or unsafe is refused", () => {
	for (const bad of refusals) {
		assert.throws(
			() => createClock(bad),
			{ name: "RangeError", message: new RegExp(`^the start time must be .*got ${bad}$`) },
			String(bad),
		);
	}
});

test("advance moves the clock forward by the given milliseconds", () => {
	const clock = createClock(start);
	clock.advance(60_000);
	assert.equal(clock.now(), start + 60_000);
	clock.advance(1);
	assert.equal(clock.now(), start + 60_001);
});

test("advance by 0 leaves the clock where it is", () => {
	const clock = createClock(start);
	clock.advance(0);
	assert.equal(clock.now(), start);
});

test("advance refuses a negative, NaN, infinite or fractional step and leaves the clock alone", () => {
	const clock = createClock(start);
	for (const bad of refusals) {
		assert.throws(() => clock.advance(bad), { name: "RangeError", message: /^advance must be/ }, String(bad));
	}
	assert.equal(clock.now(), start);
});

test("advance refuses to move past the largest safe integer", () => {
	const clock = createClock(Number.MAX_SAFE_INTEGER - 1);
	clock.advance(1);
	assert.throws(() => clock.advance(1), { name: "RangeError", message: /^the time after advance must be/ });
	assert.equal(clock.now(), Number.MAX_SAFE_INTEGER);
});

test("set moves the clock backward or forward", () => {
	const clock = createClock(start);
	clock.set(start - 5_000);
	assert.equal(clock.now(), start - 5_000);
	clock.set(start + 5_000);
	assert.equal(clock.now(), start + 5_000);
});

test("set refuses NaN, infinite, negative and fractional times and leaves the clock alone", () => {
	const clock = createClock(start);
	for (const bad of refusals) {
		assert.throws(() => clock.set(bad), { name: "RangeError", message: /^set must be/ }, String(bad));
	}
	assert.equal(clock.now(), start);
});

test("now can be passed as a plain function, as exercises take it", () => {
	const clock = createClock(start);
	const { now } = clock;
	clock.advance(1_000);
	assert.equal(now(), start + 1_000);
});

test("two clocks do not share time", () => {
	const a = createClock(start);
	const b = createClock(start);
	a.advance(1);
	assert.equal(b.now(), start);
});

test("after any sequence of advances the clock reads the start plus their sum, and never goes back", async () => {
	await fc.assert(
		fc.property(fc.nat({ max: 2 ** 40 }), fc.array(fc.nat({ max: 2 ** 32 })), (from, steps) => {
			const clock = createClock(from);
			let last = clock.now();
			for (const step of steps) {
				clock.advance(step);
				assert.ok(clock.now() >= last);
				last = clock.now();
			}
			assert.equal(clock.now(), from + steps.reduce((sum, s) => sum + s, 0));
		}),
	);
});
