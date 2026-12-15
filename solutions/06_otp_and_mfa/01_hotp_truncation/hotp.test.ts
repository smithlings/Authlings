import assert from "node:assert/strict";
import { test } from "node:test";
import { hotp, truncate } from "./hotp.ts";
import { hotpVectors, secret } from "./vectors.ts";

export const shipped_failure = "RFC 4226 Appendix D, count 0";

test("truncating the Table 1 HMAC values gives the Table 2 numbers", () => {
	for (const vector of hotpVectors) {
		assert.equal(
			truncate(Buffer.from(vector.hmac, "hex")),
			Number(vector.truncatedDecimal),
			`RFC 4226 Appendix D, count ${vector.count}: the 31-bit value must be ${vector.truncatedDecimal} (RFC 4226 section 5.3)`,
		);
	}
});

test("HOTP values for counts 0 to 9 match Table 2", () => {
	const key = Buffer.from(secret, "ascii");
	for (const vector of hotpVectors) {
		assert.equal(
			hotp(key, vector.count),
			vector.hotp,
			`RFC 4226 Appendix D, count ${vector.count}: the 6-digit value must be ${vector.hotp}`,
		);
	}
});
