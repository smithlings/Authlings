import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { createOtpVerifier } from "./accept_once.ts";
import { hotp, stepAt } from "./otp.ts";

export const shipped_failure = "the same code is accepted only once";

// the secret of RFC 4226 Appendix D, so codes of different steps are known to differ
const secret = Buffer.from("12345678901234567890", "ascii");
const other = Buffer.from("12345678901234567891", "ascii");

function setup() {
	const clock = createClock(1_800_000_030_000);
	const verifier = createOtpVerifier(
		new Map([
			["amara@example.com", secret],
			["chen@example.org", other],
		]),
		clock.now,
	);
	return { clock, verifier, step: stepAt(clock.now()) };
}

test("the same code is accepted only once", () => {
	const { verifier, step } = setup();
	const code = hotp(secret, step);
	assert.equal(verifier.verify("amara@example.com", code), true, "the first use of a valid code is accepted");
	assert.equal(
		verifier.verify("amara@example.com", code),
		false,
		"the same code is accepted only once: a replay inside the step must fail (RFC 6238 section 5.2, NIST SP 800-63B-4 section 3.1.4.2)",
	);
});

test("a code of an earlier step is refused after a later step was used", () => {
	const { verifier, step } = setup();
	assert.equal(verifier.verify("amara@example.com", hotp(secret, step + 1)), true);
	assert.equal(
		verifier.verify("amara@example.com", hotp(secret, step)),
		false,
		"the clock is inside the window of both steps, but a step older than the last one used is a replay of the past",
	);
});

test("the next step's code is accepted and one account's use does not block another", () => {
	const { clock, verifier, step } = setup();
	assert.equal(verifier.verify("amara@example.com", hotp(secret, step)), true);
	assert.equal(verifier.verify("chen@example.org", hotp(other, step)), true, "the record is per account");
	clock.advance(30_000);
	assert.equal(verifier.verify("amara@example.com", hotp(secret, step + 1)), true, "a new step brings a new code");
});

test("a wrong code is refused and does not use up the step", () => {
	const { verifier, step } = setup();
	assert.equal(verifier.verify("amara@example.com", "000000"), false);
	assert.equal(verifier.verify("amara@example.com", hotp(secret, step)), true);
});
