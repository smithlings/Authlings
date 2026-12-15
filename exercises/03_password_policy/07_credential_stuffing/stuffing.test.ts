import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { ADDRESS_LIMIT, createLimiter, WINDOW_MS } from "./stuffing.ts";

export const shipped_failure = "per address";

const stuffer = "203.0.113.7";
const customer = "198.51.100.20";

function setup(): { clock: ReturnType<typeof createClock>; limiter: ReturnType<typeof createLimiter> } {
	const clock = createClock(1_800_000_000_000);
	return { clock, limiter: createLimiter(clock.now) };
}

/** One wrong guess on a fresh account from the address; false once the address is refused. */
function stuff(limiter: ReturnType<typeof createLimiter>, address: string, n: number): boolean {
	const account = `user${n}@example.com`;
	if (!limiter.check(account, address).allowed) return false;
	limiter.fail(account, address);
	return true;
}

test("an account that has failed waits, and another account does not", () => {
	const { limiter } = setup();
	limiter.fail("amara@example.com", customer);
	assert.equal(limiter.check("amara@example.com", customer).allowed, false);
	assert.equal(limiter.check("chen@example.org", customer).allowed, true);
});

test("one guess per account across 500 accounts is stopped per address", () => {
	const { limiter } = setup();
	let allowed = 0;
	for (let n = 0; n < 500; n++) if (stuff(limiter, stuffer, n)) allowed++;
	assert.equal(
		allowed,
		ADDRESS_LIMIT,
		`a run of single guesses on many accounts must be stopped per address after ${ADDRESS_LIMIT} failures (OWASP Credential Stuffing Prevention)`,
	);
});

test("the refusal says how long to wait, and the address is let back after the window", () => {
	const { limiter, clock } = setup();
	for (let n = 0; n < ADDRESS_LIMIT; n++) stuff(limiter, stuffer, n);
	const decision = limiter.check("user900@example.com", stuffer);
	assert.ok(
		!decision.allowed && decision.retryAfterMs > 0 && decision.retryAfterMs <= WINDOW_MS,
		"a refused address is told how long until its oldest failure leaves the window",
	);
	clock.advance(WINDOW_MS);
	assert.equal(limiter.check("user900@example.com", stuffer).allowed, true, "failures older than the window no longer count");
});

test("a customer at another address is unaffected by the stuffer", () => {
	const { limiter } = setup();
	for (let n = 0; n < 500; n++) stuff(limiter, stuffer, n);
	assert.equal(limiter.check("amara@example.com", customer).allowed, true, "the limit is per address, so another address keeps working");
	limiter.succeed("amara@example.com", customer);
});

test("a success on the stuffer's own account does not clear the address", () => {
	const { limiter } = setup();
	let allowed = 0;
	for (let n = 0; n < 500; n++) {
		if (stuff(limiter, stuffer, n)) allowed++;
		if (limiter.check("mallory@example.net", stuffer).allowed) limiter.succeed("mallory@example.net", stuffer);
	}
	assert.equal(allowed, ADDRESS_LIMIT, "a login to an account the attacker owns must not reset the per address count");
});
