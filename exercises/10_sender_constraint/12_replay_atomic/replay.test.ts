import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { type ReplayStore, recordProof } from "./replay.ts";

export const shipped_failure = "only one of two concurrent copies of a proof must be accepted";

const JKT = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

interface Memory extends ReplayStore {
	entries: Map<string, number>;
	ttls: number[];
}

function memoryStore(now: () => number): Memory {
	const entries = new Map<string, number>();
	const ttls: number[] = [];
	const live = (key: string): boolean => (entries.get(key) ?? 0) > now();
	return {
		entries,
		ttls,
		get: async (key) => live(key),
		set: async (key, ttlSeconds) => {
			ttls.push(ttlSeconds);
			entries.set(key, now() + ttlSeconds * 1000);
		},
		setIfAbsent: async (key, ttlSeconds) => {
			if (live(key)) return false;
			ttls.push(ttlSeconds);
			entries.set(key, now() + ttlSeconds * 1000);
			return true;
		},
	};
}

/** A store whose get() answers only after two callers are waiting: both copies read before either writes. */
function racingStore(now: () => number): ReplayStore {
	const inner = memoryStore(now);
	let arrivals = 0;
	let release: () => void = () => {};
	const gate = new Promise<void>((resolve) => {
		release = resolve;
	});
	return {
		...inner,
		get: async (key) => {
			const answer = await inner.get(key);
			arrivals += 1;
			if (arrivals >= 2) release();
			await gate;
			return answer;
		},
	};
}

test("only one of two concurrent copies of a proof is accepted", { timeout: 5000 }, async () => {
	const store = racingStore(createClock(1_800_000_000_000).now);
	const answers = await Promise.all([recordProof(store, JKT, "e1j3V_bKic8-LAEB", 66), recordProof(store, JKT, "e1j3V_bKic8-LAEB", 66)]);
	assert.deepEqual(
		answers.toSorted(),
		[false, true],
		"only one of two concurrent copies of a proof must be accepted: get then set leaves a gap both fall into (RFC 9449 section 11.1)",
	);
});

test("a proof is refused the second time and accepted again once its entry expires", async () => {
	const clock = createClock(1_800_000_000_000);
	const store = memoryStore(clock.now);
	assert.equal(await recordProof(store, JKT, "e1j3V_bKic8-LAEB", 66), true, "the first use is accepted");
	assert.equal(await recordProof(store, JKT, "e1j3V_bKic8-LAEB", 66), false, "the second use is a replay (RFC 9449 section 11.1)");
	clock.advance(66_000);
	assert.equal(
		await recordProof(store, JKT, "e1j3V_bKic8-LAEB", 66),
		true,
		"an expired entry is forgotten: the store would grow forever otherwise",
	);
});

test("the store key names the client key and holds a hash of the jti, never the jti", async () => {
	const store = memoryStore(createClock(1_800_000_000_000).now);
	const hugeJti = "A".repeat(100_000);
	await recordProof(store, JKT, hugeJti, 66);
	const [key = ""] = store.entries.keys();
	assert.ok(key.startsWith(`${JKT}:`), "the key starts with the thumbprint, so another client cannot burn this client's jti");
	assert.ok(key.length < 100, "only a hash of the jti is stored (RFC 9449 section 11.1)");
});

test("the same jti from two different keys is two different proofs", async () => {
	const store = memoryStore(createClock(1_800_000_000_000).now);
	assert.equal(await recordProof(store, JKT, "shared-jti", 66), true);
	assert.equal(
		await recordProof(store, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", "shared-jti", 66),
		true,
		"an attacker choosing a victim's jti must not burn it",
	);
});
