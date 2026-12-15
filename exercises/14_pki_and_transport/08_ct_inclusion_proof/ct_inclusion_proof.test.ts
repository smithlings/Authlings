import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { verifyInclusion } from "./ct_inclusion_proof.ts";

export const shipped_failure = "a valid proof must verify";

// The tree and its proofs are built here from the definitions in RFC 9162
// sections 2.1.1 (MTH) and 2.1.3.1 (PATH), independently of the exercise.
function sha256(...parts: Uint8Array[]): Buffer {
	const hash = createHash("sha256");
	for (const part of parts) hash.update(part);
	return hash.digest();
}

function largestPowerOfTwoBelow(n: number): number {
	let k = 1;
	while (k * 2 < n) k *= 2;
	return k;
}

function mth(entries: readonly Uint8Array[]): Buffer {
	const [only] = entries;
	if (entries.length === 0) return sha256();
	if (entries.length === 1 && only !== undefined) return sha256(Uint8Array.of(0x00), only);
	const k = largestPowerOfTwoBelow(entries.length);
	return sha256(Uint8Array.of(0x01), mth(entries.slice(0, k)), mth(entries.slice(k)));
}

function path(m: number, entries: readonly Uint8Array[]): Buffer[] {
	if (entries.length <= 1) return [];
	const k = largestPowerOfTwoBelow(entries.length);
	return m < k ? [...path(m, entries.slice(0, k)), mth(entries.slice(k))] : [...path(m - k, entries.slice(k)), mth(entries.slice(0, k))];
}

const d = Array.from({ length: 8 }, (_, i) => new TextEncoder().encode(`certificate entry d${i}`));
const seven = d.slice(0, 7);
const root7 = mth(seven);

function entry(i: number): Uint8Array {
	const value = d[i];
	if (value === undefined) throw new RangeError(`no entry d${i}`);
	return value;
}

test("the proofs of the section 2.1.5 example tree verify", () => {
	// Section 2.1.5: the proof for d0 is [b, h, l], for d6 is [i, k].
	assert.equal(path(0, seven).length, 3);
	assert.equal(path(6, seven).length, 2);
	for (let m = 0; m < 7; m++) {
		assert.equal(
			verifyInclusion(entry(m), m, 7, path(m, seven), root7),
			true,
			`a valid proof must verify: d${m} in the tree of 7 (RFC 9162 section 2.1.3.2)`,
		);
	}
});

test("every proof in every tree of 1 to 8 entries verifies", () => {
	for (let n = 1; n <= 8; n++) {
		const entries = d.slice(0, n);
		for (let m = 0; m < n; m++) {
			assert.equal(verifyInclusion(entry(m), m, n, path(m, entries), mth(entries)), true, `d${m} in a tree of ${n}`);
		}
	}
});

test("a proof for another index or another entry is refused", () => {
	assert.equal(verifyInclusion(entry(3), 2, 7, path(3, seven), root7), false, "the index decides the side of every sibling");
	assert.equal(verifyInclusion(entry(4), 3, 7, path(3, seven), root7), false, "d4 is not at index 3");
	assert.equal(verifyInclusion(entry(7), 6, 7, path(6, seven), root7), false, "d7 is not in the tree of 7");
});

test("an index outside the tree is refused", () => {
	assert.equal(verifyInclusion(entry(6), 7, 7, path(6, seven), root7), false, "leaf_index >= tree_size fails (step 1)");
});

test("a proof of the wrong length is refused", () => {
	const proof = path(6, seven);
	assert.equal(verifyInclusion(entry(6), 6, 7, [...proof, root7], root7), false, "a path longer than the tree is high fails (step 4a)");
	assert.equal(verifyInclusion(entry(0), 0, 7, path(0, seven).slice(0, 2), root7), false, "a short path leaves sn above 0 (step 5)");
});

test("an interior node cannot pose as a leaf", () => {
	// In the tree of 4, g = HASH(0x01 || a || b) and the root is
	// HASH(0x01 || g || h). Without the 0x00 leaf prefix, the bytes
	// 0x01 || a || b would hash to g and prove "inclusion" at index 0 of a
	// tree of 2 (section 2.1.1).
	const four = d.slice(0, 4);
	const interior = Buffer.concat([Uint8Array.of(0x01), mth([entry(0)]), mth([entry(1)])]);
	assert.equal(verifyInclusion(interior, 0, 2, [mth(four.slice(2))], mth(four)), false);
});
