import assert from "node:assert/strict";
import { test } from "node:test";
import { deployment } from "./deployment.ts";

export const shipped_failure = "20 processes each holding their own store accept one proof 20 times";

const WINDOW_SECONDS = 60 + 5;

/** What a captured proof meets when a load balancer sends it once to each of n processes. */
async function acceptances(storeKind: "memory" | "shared", processes: number): Promise<number> {
	const shared = new Set<string>();
	const stores = Array.from({ length: processes }, () => (storeKind === "shared" ? shared : new Set<string>()));
	let accepted = 0;
	for (const store of stores) {
		const key = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I:fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo";
		if (!store.has(key)) {
			store.add(key);
			accepted += 1;
		}
	}
	return accepted;
}

test("one captured proof is accepted once across 20 processes", async () => {
	assert.equal(
		await acceptances(deployment.twentyProcesses, 20),
		1,
		"20 processes each holding their own store accept one proof 20 times: the store must be shared (RFC 9449 section 11.1)",
	);
});

test("a Redis that holds replay keys never evicts them", () => {
	assert.equal(
		deployment.redisMaxmemoryPolicy,
		"noeviction",
		"every replay key has a ttl, so any other policy may delete a live one and reopen its proof (Redis maxmemory-policy)",
	);
});

test("a key lives for the whole time its proof can be accepted", () => {
	assert.ok(
		deployment.ttlSeconds >= WINDOW_SECONDS,
		`a proof is acceptable for ${WINDOW_SECONDS} s (60 old, 5 ahead); a shorter ttl forgets it while it still passes (RFC 9449 section 11.1)`,
	);
	assert.ok(deployment.ttlSeconds <= WINDOW_SECONDS + 5, "one second of margin is enough: a long ttl only fills the store");
});

test("the live key count is the arrival rate times the ttl", () => {
	assert.equal(
		deployment.liveKeysAt500rps,
		500 * deployment.ttlSeconds,
		"size the store from rate times ttl: 500 per second for the ttl chosen",
	);
});
