// Copying someone's Argon2 numbers fits their hardware, not yours. RFC 9106
// section 4 gives a procedure: take the memory you can spare, then "Figure
// out the maximum t such that the running time does not exceed the affordable
// time. If it even exceeds for t = 1, reduce m accordingly." The OWASP
// Password Storage Cheat Sheet sets the floor, a set of equal-strength
// choices (m=19456 with t=2, m=47104 with t=1, and so on, p=1). A budget that
// cannot reach one of them must be refused, not rounded down to something weak.
// `cost` stands in for a timing run so the tests need no clock.
//
//	Math.floor(19_456 / 2); // 9728, memory halved
//
// TODO:
//  1. Replace the copied constant: halve the memory until one pass fits the
//     latency, then raise the passes while they still fit.
//  2. Throw a RangeError when the result is below the OWASP floor.
export interface Budget {
	readonly maxMemoryKiB: number;
	readonly maxLatencyMs: number;
}

export interface Argon2Choice {
	readonly memoryKiB: number;
	readonly passes: number;
	readonly parallelism: 1;
}

/** Milliseconds one hash takes at this memory and pass count, from a benchmark on the target machine. */
export type CostModel = (memoryKiB: number, passes: number) => number;

// OWASP Password Storage Cheat Sheet, Argon2id: each pair is as strong as the others.
export const OWASP_FLOOR: readonly { readonly memoryKiB: number; readonly passes: number }[] = [
	{ memoryKiB: 47_104, passes: 1 },
	{ memoryKiB: 19_456, passes: 2 },
	{ memoryKiB: 12_288, passes: 3 },
	{ memoryKiB: 9_216, passes: 4 },
	{ memoryKiB: 7_168, passes: 5 },
];

export function meetsFloor(choice: Pick<Argon2Choice, "memoryKiB" | "passes">): boolean {
	return OWASP_FLOOR.some((floor) => choice.memoryKiB >= floor.memoryKiB && choice.passes >= floor.passes);
}

export function tune(budget: Budget, cost: CostModel): Argon2Choice {
	let memoryKiB = budget.maxMemoryKiB;
	while (memoryKiB > 8 && cost(memoryKiB, 1) > budget.maxLatencyMs) memoryKiB = Math.floor(memoryKiB / 2);
	let passes = 1;
	while (cost(memoryKiB, passes + 1) <= budget.maxLatencyMs) passes++;
	const choice: Argon2Choice = { memoryKiB, passes, parallelism: 1 };
	if (!meetsFloor(choice)) throw new RangeError(`${memoryKiB} KiB with ${passes} passes is below the OWASP Argon2id minimum`);
	return choice;
}
