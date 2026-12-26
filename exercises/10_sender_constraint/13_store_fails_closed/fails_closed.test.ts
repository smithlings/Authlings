import assert from "node:assert/strict";
import { test } from "node:test";
import { acceptFirstUse, type ReplayStore } from "./fails_closed.ts";

export const shipped_failure = "a proof must be refused while the store is down";

const KEY = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I:fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo";

function storeAnswering(answer: () => Promise<unknown>): ReplayStore {
	return { setIfAbsent: async () => (await answer()) as boolean };
}

test("a proof must be refused while the store is down", async () => {
	const down = storeAnswering(async () => {
		throw new Error("connect ECONNREFUSED 10.0.4.17:6379");
	});
	assert.equal(
		await acceptFirstUse(down, KEY, 66),
		false,
		"a proof must be refused while the store is down: an unchecked proof is not a checked one (RFC 9449 section 7.1)",
	);
});

test("a store that throws before it returns a promise is refused too", async () => {
	const broken: ReplayStore = {
		setIfAbsent: () => {
			throw new Error("pool exhausted");
		},
	};
	assert.equal(await acceptFirstUse(broken, KEY, 66), false, "a synchronous failure is still a failed check");
});

test("an answer that is not the boolean true is not a first use", async () => {
	for (const answer of ["OK", null, undefined, 1, {}]) {
		assert.equal(
			await acceptFirstUse(
				storeAnswering(async () => answer),
				KEY,
				66,
			),
			false,
			`the answer ${JSON.stringify(answer)} must not be read as first use`,
		);
	}
});

test("the store's own answer decides when it is working", async () => {
	assert.equal(
		await acceptFirstUse(
			storeAnswering(async () => true),
			KEY,
			66,
		),
		true,
		"a first use is accepted",
	);
	assert.equal(
		await acceptFirstUse(
			storeAnswering(async () => false),
			KEY,
			66,
		),
		false,
		"a replay is refused",
	);
});
