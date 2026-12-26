import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { attempt, createThrottle, MAX_FAILURES, type Outcome } from "./throttle.ts";

export const shipped_failure = "lock the account";

const section = "NIST SP 800-63B-4 section 3.2.2";
const HOUR = 3_600_000;
const account = "amara@example.com";

function setup(): {
	guess: (right: boolean) => Outcome;
	clock: ReturnType<typeof createClock>;
	throttle: ReturnType<typeof createThrottle>;
} {
	const clock = createClock(1_800_000_000_000);
	const throttle = createThrottle(clock.now);
	return { clock, throttle, guess: (right) => attempt(throttle, account, () => right) };
}

/** A wrong guess made once any wait has ended, as a patient attacker or a forgetful owner would. */
function wrongAfterWaiting(t: ReturnType<typeof setup>): Outcome {
	const decision = t.throttle.check(account);
	t.clock.advance(decision.allowed ? 0 : decision.retryAfterMs);
	return t.guess(false);
}

test("the first failures are answered and then the account waits", () => {
	const t = setup();
	for (let i = 0; i < 5; i++) assert.equal(wrongAfterWaiting(t), "wrong");
	assert.equal(t.guess(true), "wait", "right after a failure even the right password waits");
});

test("the owner gets in once the wait has passed, so 5 wrong guesses do not lock the account", () => {
	const t = setup();
	for (let i = 0; i < 5; i++) wrongAfterWaiting(t);
	t.clock.advance(30_000 * 2 ** 4 - 1);
	assert.equal(t.guess(true), "wait", "30 seconds doubling: the 5th failure waits 480 seconds");
	t.clock.advance(1);
	assert.equal(t.guess(true), "ok", `the wait ends, so an attacker's wrong guesses cannot lock the account out forever (${section})`);
});

test("the first wait is 30 seconds and each failure doubles it", () => {
	const { guess, throttle, clock } = setup();
	const waits: number[] = [];
	for (let i = 0; i < 4; i++) {
		guess(false);
		const decision = throttle.check(account);
		waits.push(decision.allowed ? 0 : decision.retryAfterMs);
		clock.advance(waits.at(-1) ?? 0);
	}
	assert.deepEqual(waits, [30_000, 60_000, 120_000, 240_000], `the wait increases as failures approach the limit (${section})`);
});

test("a wait never exceeds one hour", () => {
	const { guess, throttle, clock } = setup();
	let longest = 0;
	for (let i = 0; i < MAX_FAILURES - 1; i++) {
		assert.equal(guess(false), "wrong");
		const decision = throttle.check(account);
		const wait = decision.allowed ? 0 : decision.retryAfterMs;
		longest = Math.max(longest, wait);
		clock.advance(wait);
	}
	assert.equal(longest, HOUR, `waits grow up to an hour and no further (${section})`);
});

test("the 100th consecutive failure disables the authenticator", () => {
	const { guess, throttle, clock } = setup();
	for (let i = 0; i < MAX_FAILURES; i++) {
		const decision = throttle.check(account);
		clock.advance(decision.allowed ? 0 : decision.retryAfterMs);
		assert.equal(guess(false), "wrong");
	}
	clock.advance(24 * HOUR);
	assert.equal(guess(true), "disabled", `no more than 100 consecutive failures, then the authenticator is disabled (${section})`);
});

test("a success clears the failures", () => {
	const { guess, throttle, clock } = setup();
	for (let i = 0; i < 3; i++) {
		guess(false);
		const decision = throttle.check(account);
		clock.advance(decision.allowed ? 0 : decision.retryAfterMs);
	}
	assert.equal(guess(true), "ok");
	guess(false);
	const decision = throttle.check(account);
	assert.ok(
		!decision.allowed && decision.retryAfterMs === 30_000,
		`the verifier SHOULD disregard previous failed attempts after a success (${section})`,
	);
});

test("another account is not affected", () => {
	const { guess, throttle } = setup();
	for (let i = 0; i < 5; i++) guess(false);
	assert.equal(throttle.check("chen@example.org").allowed, true);
});
