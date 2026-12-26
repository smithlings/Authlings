import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { createResetStore } from "./reset_tokens.ts";

export const shipped_failure = "a reset token works once";

const email = "amara@example.com";

test("a reset token works once", () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const store = createResetStore(clock.now);
	const token = store.issue(email);
	assert.equal(store.redeem(token), email, "the first redeem returns the account");
	assert.equal(
		store.redeem(token),
		undefined,
		"a reset token works once: a replayed link must be refused (OWASP Forgot Password Cheat Sheet)",
	);
});

test("a reset token expires", () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const store = createResetStore(clock.now);
	const token = store.issue(email);
	clock.advance(20 * 60 * 1000);
	assert.equal(store.redeem(token), undefined, "a token older than its lifetime must be refused");
});

test("the store keeps a digest of the token", () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const store = createResetStore(clock.now);
	const token = store.issue(email);
	assert.ok(!store.stored().includes(token), "a leaked store must not hand out working reset links");
});

test("an unknown token is refused", () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const store = createResetStore(clock.now);
	store.issue(email);
	assert.equal(store.redeem("not-a-token"), undefined);
});
