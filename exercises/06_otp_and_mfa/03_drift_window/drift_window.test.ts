import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { verifyTotp } from "./drift_window.ts";
import { hotp, stepAt } from "./otp.ts";

export const shipped_failure = "a code from two steps ago is refused";

// the secret of RFC 4226 Appendix D, so the neighbouring codes are known to differ
const secret = Buffer.from("12345678901234567890", "ascii");
const clock = createClock(1_800_000_030_000);
const step = stepAt(clock.now());

test("the current code and the neighbouring steps are accepted", () => {
	for (const offset of [0, -1, 1]) {
		assert.equal(
			verifyTotp(secret, hotp(secret, step + offset), clock.now),
			true,
			`the code for step ${offset >= 0 ? "+" : ""}${offset} is one step of network delay or clock drift (RFC 6238 section 5.2)`,
		);
	}
});

test("a code from two steps ago is refused", () => {
	assert.equal(
		verifyTotp(secret, hotp(secret, step - 2), clock.now),
		false,
		"a code from two steps ago is refused: RFC 6238 section 5.2 recommends at most one step of delay",
	);
});

test("a code from two steps ahead and a code from ten steps ago are refused", () => {
	for (const offset of [2, -10]) {
		assert.equal(
			verifyTotp(secret, hotp(secret, step + offset), clock.now),
			false,
			`the code for step ${offset} is outside the window (RFC 6238 section 5.2)`,
		);
	}
});

test("the window moves with the clock", () => {
	const old = hotp(secret, step - 1);
	clock.advance(60_000);
	assert.equal(verifyTotp(secret, old, clock.now), false, "a code that was current one minute ago has left the window");
});
