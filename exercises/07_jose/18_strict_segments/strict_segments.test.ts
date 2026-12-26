import assert from "node:assert/strict";
import { test } from "node:test";
import { hs256Key } from "#kit/keys.ts";
import { accessClaims, aesKey, encryptDir, hmacSigner, replaceSegment, respell, sign, start } from "../fixtures/tokens.ts";
import { splitCompact, verifyJws } from "./strict_segments.ts";

export const shipped_failure = "a re-spelled segment must be refused";

test("a re-spelled copy of a revoked JWS is refused in every segment", async () => {
	const key = await hs256Key();
	const token = await sign({ alg: "HS256", kid: "key-1" }, accessClaims(start), hmacSigner(key));
	const revoked = new Set([token]);
	let tried = 0;
	for (const index of [0, 1, 2]) {
		const segment = token.split(".")[index] ?? "";
		if (segment.length % 4 === 0) continue;
		tried += 1;
		const copy = replaceSegment(token, index, respell(segment));
		assert.notEqual(copy, token, "the copy is spelled differently");
		assert.equal(
			await verifyJws(copy, key, revoked),
			undefined,
			`a re-spelled segment must be refused: segment ${index} decodes to the same bytes as a revoked token (RFC 7515 section 5.2)`,
		);
	}
	assert.ok(tried >= 2, "the test token has at least two segments with spare bits");
});

test("a re-spelled JWE segment is refused in every segment", async () => {
	const token = await encryptDir({ kid: "key-1" }, new TextEncoder().encode("{}"), await aesKey());
	assert.equal(token.split(".").length, 5, "a compact JWE has five segments (RFC 7516 section 7.1)");
	assert.deepEqual(splitCompact(token), token.split("."), "the original spelling is accepted");
	let tried = 0;
	for (const index of [0, 2, 3, 4]) {
		const segment = token.split(".")[index] ?? "";
		if (segment.length % 4 === 0) continue;
		tried += 1;
		assert.equal(
			splitCompact(replaceSegment(token, index, respell(segment))),
			undefined,
			`JWE segment ${index} must be in canonical spelling (RFC 7516 section 5.2)`,
		);
	}
	assert.ok(tried >= 2, "the test token has at least two segments with spare bits");
});

test("padding and the standard base64 alphabet are refused", () => {
	assert.equal(splitCompact("e30=.e30.e30"), undefined, "no additional characters, so no padding (RFC 7515 section 2)");
	assert.equal(splitCompact("e30.e30.a+b"), undefined, "+ and / are not in the base64url alphabet (RFC 4648 section 5)");
	assert.equal(splitCompact("e30.e30"), undefined, "two segments is neither a JWS nor a JWE");
});

test("a token in canonical spelling still verifies", async () => {
	const key = await hs256Key();
	const token = await sign({ alg: "HS256", kid: "key-1" }, accessClaims(start, { sub: "user-4821" }), hmacSigner(key));
	assert.equal((await verifyJws(token, key, new Set()))?.sub, "user-4821", "the signed token is accepted");
});
