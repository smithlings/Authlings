import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { createReplayGuard } from "./txn_token_replay.ts";

export const shipped_failure = "the second use of the same txn must be declined as a replay";

const draft = "draft-ietf-oauth-transaction-tokens-11";
const start = Date.UTC(2026, 11, 14);
const exp = Math.floor(start / 1000) + 300;

test("a txn is accepted the first time", () => {
	const guard = createReplayGuard(createClock(start).now);
	assert.equal(guard.accept({ txn: "9d3f8c52-1b0e-4c6a-8f55-0a2d6f7e91b4", exp }), true, "a token never seen before must be accepted");
});

test("the second use of the same txn is declined", () => {
	const guard = createReplayGuard(createClock(start).now);
	const claims = { txn: "9d3f8c52-1b0e-4c6a-8f55-0a2d6f7e91b4", exp };
	guard.accept(claims);
	assert.equal(guard.accept(claims), false, `the second use of the same txn must be declined as a replay (${draft} section 13.2)`);
	assert.equal(guard.accept(claims), false, "and the third");
});

test("a different txn is not affected", () => {
	const guard = createReplayGuard(createClock(start).now);
	guard.accept({ txn: "9d3f8c52-1b0e-4c6a-8f55-0a2d6f7e91b4", exp });
	assert.equal(guard.accept({ txn: "0c7e44aa-6f21-47d0-b3a9-5e8d12c0f6d3", exp }), true, "another transaction is a different token");
});

test("a txn is forgotten once its token has expired, so the store does not grow without bound", () => {
	const clock = createClock(start);
	const guard = createReplayGuard(clock.now);
	guard.accept({ txn: "9d3f8c52-1b0e-4c6a-8f55-0a2d6f7e91b4", exp });
	guard.accept({ txn: "0c7e44aa-6f21-47d0-b3a9-5e8d12c0f6d3", exp });
	clock.advance(299_999);
	assert.equal(guard.size(), 2, "both are remembered until the last millisecond before exp");
	clock.advance(1);
	assert.equal(guard.size(), 0, `the record is dropped once the token could no longer be accepted (${draft} section 13.2)`);
});

test("an expired token is declined and not remembered", () => {
	const clock = createClock(start + 301_000);
	const guard = createReplayGuard(clock.now);
	assert.equal(guard.accept({ txn: "9d3f8c52-1b0e-4c6a-8f55-0a2d6f7e91b4", exp }), false, "a token past exp is refused");
	assert.equal(guard.size(), 0, "and leaves nothing behind");
});
