import assert from "node:assert/strict";
import { test } from "node:test";
import { MAX_P2C, pbes2Count } from "./pbes2_count_limit.ts";

export const shipped_failure = "p2c above 1,200,000 must be refused";

const header = (p2c: unknown): Record<string, unknown> => ({
	alg: "PBES2-HS256+A128KW",
	enc: "A128GCM",
	p2s: "2WCTcJZ1Rvd_CJuJripQ1w",
	p2c,
});

test("a count far above the limit is refused before any PBKDF2 round runs", () => {
	for (const p2c of [1_200_001, 10_000_000, 2 ** 31]) {
		assert.throws(
			() => pbes2Count(header(p2c)),
			RangeError,
			`p2c above 1,200,000 must be refused, got ${p2c} (RFC 8725bis draft -10 section 3.13, CVE-2023-52428)`,
		);
	}
});

test("the limit is twice OWASP's 600,000 rounds", () => {
	assert.equal(MAX_P2C, 1_200_000, "twice 600,000 is the RECOMMENDED limit (RFC 8725bis draft -10 section 3.13)");
});

test("counts from the minimum up to the limit are used as given", () => {
	for (const p2c of [1000, 4096, 600_000, 1_200_000]) {
		assert.equal(pbes2Count(header(p2c)), p2c, `p2c ${p2c} is within the limits and must be accepted`);
	}
});

test("a count that is not a positive integer of at least 1000 is refused", () => {
	for (const p2c of [undefined, 0, -1, 999, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "600000", 2 ** 53]) {
		assert.throws(
			() => pbes2Count(header(p2c)),
			RangeError,
			`p2c ${String(p2c)} must be refused: "a positive JSON integer", at least 1000 (RFC 7518 section 4.8.1.2)`,
		);
	}
});
