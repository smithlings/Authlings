import assert from "node:assert/strict";
import { test } from "node:test";
import { type CostModel, meetsFloor, tune } from "./tune.ts";

export const shipped_failure = "the largest t that fits";

// A machine where one pass over 64 MiB takes 64 ms and time scales with both.
const cost: CostModel = (memoryKiB, passes) => (passes * memoryKiB) / 1024;

test("with memory to spare, the passes fill the latency budget", () => {
	const choice = tune({ maxMemoryKiB: 65_536, maxLatencyMs: 500 }, cost);
	assert.deepEqual(
		choice,
		{ memoryKiB: 65_536, passes: 7, parallelism: 1 },
		"use all the memory and the largest t that fits the latency: 7 passes take 448 ms, 8 take 512 ms (RFC 9106 section 4, step 10)",
	);
});

test("when one pass is too slow, the memory shrinks instead", () => {
	const choice = tune({ maxMemoryKiB: 262_144, maxLatencyMs: 100 }, cost);
	assert.deepEqual(
		choice,
		{ memoryKiB: 65_536, passes: 1, parallelism: 1 },
		"256 and 128 MiB take over 100 ms a pass, 64 MiB fits (RFC 9106 section 4)",
	);
	assert.ok(cost(choice.memoryKiB, choice.passes) <= 100);
});

test("a budget below the OWASP floor is refused", () => {
	assert.throws(
		() => tune({ maxMemoryKiB: 65_536, maxLatencyMs: 20 }, cost),
		RangeError,
		"16 MiB with one pass is weaker than every OWASP Argon2id choice: refuse it instead of returning it",
	);
});

test("the floor is a set of equal-strength pairs", () => {
	assert.equal(meetsFloor({ memoryKiB: 19_456, passes: 2 }), true);
	assert.equal(meetsFloor({ memoryKiB: 19_456, passes: 1 }), false, "19 MiB needs two passes (OWASP Password Storage Cheat Sheet)");
	assert.equal(meetsFloor({ memoryKiB: 7_168, passes: 5 }), true);
	assert.equal(meetsFloor({ memoryKiB: 7_168, passes: 4 }), false);
});
