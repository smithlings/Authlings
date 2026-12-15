import assert from "node:assert/strict";
import { test } from "node:test";
import { hs256Key } from "#kit/keys.ts";
import { hmacSigner, replaceSegment, segment, sign } from "../fixtures/tokens.ts";
import { decode, subjectOf, verify } from "./decode_is_not_verify.ts";

export const shipped_failure = "decoding is not verifying";

test("claims whose signature does not match are not verified", async () => {
	const key = await hs256Key();
	const token = await sign({ alg: "HS256" }, { sub: "user-4821", scope: "read" }, hmacSigner(key));
	const forged = replaceSegment(token, 1, segment({ sub: "admin", scope: "read write" }));
	assert.equal(decode(forged).sub, "admin", "decode reads whatever the payload says");
	assert.equal(
		await verify(forged, key),
		undefined,
		"decoding is not verifying: a payload changed after signing must be refused (RFC 7519 section 7.2)",
	);
});

test("a token signed with another key is not verified", async () => {
	const token = await sign({ alg: "HS256" }, { sub: "user-4821", scope: "read" }, hmacSigner(await hs256Key()));
	assert.equal(await verify(token, await hs256Key()), undefined, "a signature from another key must be refused (RFC 7515 section 5.2)");
});

test("a token with a valid signature gives its subject", async () => {
	const key = await hs256Key();
	const token = await sign({ alg: "HS256" }, { sub: "user-4821", scope: "read" }, hmacSigner(key));
	const claims = await verify(token, key);
	assert.ok(claims, "a token signed by the key verifies");
	assert.equal(subjectOf(claims), "user-4821");
});

test("decode output cannot be passed where verified claims are required", async () => {
	const token = await sign({ alg: "HS256" }, { sub: "user-4821", scope: "read" }, hmacSigner(await hs256Key()));
	// @ts-expect-error decode() gives Claims, and subjectOf() wants Verified<Claims>
	assert.equal(subjectOf(decode(token)), "user-4821", "the types keep decoded claims out of code that needs trusted ones");
});
