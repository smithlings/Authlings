import assert from "node:assert/strict";
import { test } from "node:test";
import { timeStep, totp } from "./totp.ts";
import { seeds, totpVectors } from "./vectors.ts";

export const shipped_failure = "RFC 6238 Appendix B, 59 s";

test("the time step is the floor of the Unix time over 30", () => {
	for (const vector of totpVectors) {
		assert.equal(
			timeStep(vector.unixTime),
			Number(`0x${vector.t}`),
			`RFC 6238 Appendix B, ${vector.unixTime} s: T must be 0x${vector.t} (RFC 6238 section 4.2 uses the floor function)`,
		);
	}
});

test("TOTP values match RFC 6238 Appendix B for SHA-1, SHA-256 and SHA-512", () => {
	for (const vector of totpVectors) {
		const secret = Buffer.from(seeds[vector.mode], "ascii");
		assert.equal(
			totp(secret, vector.mode, vector.unixTime, 8),
			vector.totp,
			`RFC 6238 Appendix B, ${vector.unixTime} s, ${vector.mode}: the 8-digit value must be ${vector.totp}`,
		);
	}
});
