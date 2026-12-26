import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { createMfaGate, MAX_FAILURES } from "./mfa_gate.ts";
import { hotp, stepAt } from "./otp.ts";

export const shipped_failure = "a fresh session does not reset the failure count";

// the secret of RFC 4226 Appendix D
const secret = Buffer.from("12345678901234567890", "ascii");
const account = "amara@example.com";

function setup() {
	const clock = createClock(1_800_000_030_000);
	const gate = createMfaGate(new Map([[account, secret]]), clock.now);
	const right = hotp(secret, stepAt(clock.now()));
	const wrong = right === "000000" ? "000001" : "000000";
	return { gate, right, wrong };
}

test("one session is locked after the limit of failed codes", () => {
	const { gate, wrong } = setup();
	const session = gate.startSession(account);
	for (let i = 0; i < MAX_FAILURES; i++) assert.equal(gate.submit(session, wrong), "refused");
	assert.equal(gate.submit(session, wrong), "locked", "after the limit the account stops answering");
});

test("a fresh session does not reset the failure count", () => {
	const { gate, right, wrong } = setup();
	const first = gate.startSession(account);
	for (let i = 0; i < MAX_FAILURES; i++) gate.submit(first, wrong);
	const second = gate.startSession(account);
	assert.equal(
		gate.submit(second, right),
		"locked",
		"a fresh session does not reset the failure count: the limit is per account (RFC 4226 section 7.3, NIST SP 800-63B-4 section 3.2.2)",
	);
});

test("24 sessions of 10 guesses each stay inside one allowance", () => {
	const { gate, wrong } = setup();
	let tried = 0;
	for (let i = 0; i < 24; i++) {
		const session = gate.startSession(account);
		for (let guess = 0; guess < 10; guess++) {
			if (gate.submit(session, wrong) === "refused") tried++;
		}
	}
	assert.equal(tried, MAX_FAILURES, "the AuthQuake attack gets no more guesses than one session's limit");
});

test("a correct code resets the count of consecutive failures", () => {
	const { gate, right, wrong } = setup();
	const session = gate.startSession(account);
	for (let i = 0; i < MAX_FAILURES - 1; i++) gate.submit(session, wrong);
	assert.equal(gate.submit(session, right), "accepted");
	for (let i = 0; i < MAX_FAILURES - 1; i++) assert.equal(gate.submit(session, wrong), "refused");
});
