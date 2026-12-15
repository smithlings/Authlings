import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { BoundedReplayStore } from "./bounded_store.ts";

export const shipped_failure = "forgetting a live proof";

const T0 = 1_800_000_000_000;

test("a flood of fresh proofs cannot make the store forget a live one", async () => {
	const store = new BoundedReplayStore(3, createClock(T0).now);
	await store.setIfAbsent("victim:jti-1", 66);
	await store.setIfAbsent("flood:jti-2", 66);
	await store.setIfAbsent("flood:jti-3", 66);

	await store.setIfAbsent("flood:jti-4", 66).catch(() => undefined);
	assert.equal(
		await store.setIfAbsent("victim:jti-1", 66),
		false,
		"forgetting a live proof reopens it for replay: a full store must refuse the newcomer instead (RFC 9449 section 11.1)",
	);
});

test("a proof that finds the store full is refused with an error", async () => {
	const store = new BoundedReplayStore(2, createClock(T0).now);
	await store.setIfAbsent("a", 66);
	await store.setIfAbsent("b", 66);
	await assert.rejects(store.setIfAbsent("c", 66), "a full store must fail the request: the caller refuses (RFC 9449 section 7.1)");
	assert.equal(store.size, 2, "the store does not grow past its capacity");
});

test("expired entries make room, and only live entries count as full", async () => {
	const clock = createClock(T0);
	const store = new BoundedReplayStore(2, clock.now);
	await store.setIfAbsent("a", 66);
	await store.setIfAbsent("b", 66);
	clock.advance(66_000);
	assert.equal(await store.setIfAbsent("c", 66), true, "the old entries are past their ttl and no longer count");
	assert.equal(store.size, 1, "expired entries are removed");
});

test("a key seen twice is a replay and takes no room", async () => {
	const store = new BoundedReplayStore(2, createClock(T0).now);
	assert.equal(await store.setIfAbsent("a", 66), true);
	assert.equal(await store.setIfAbsent("a", 66), false, "the second copy is a replay");
	assert.equal(store.size, 1);
});
