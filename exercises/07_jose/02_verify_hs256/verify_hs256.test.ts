import assert from "node:assert/strict";
import { test } from "node:test";
import { hs256Key } from "#kit/keys.ts";
import { accessClaims, hmacSigner, replaceSegment, segment, sign, start } from "../fixtures/tokens.ts";
import { signHs256, verifyHs256 } from "./verify_hs256.ts";

export const shipped_failure = "a swapped header must break the MAC";

test("a token whose header was swapped after signing is refused", async () => {
	const key = await hs256Key();
	const refresh = await signHs256({ alg: "HS256", typ: "rt+jwt" }, accessClaims(start), key);
	const swapped = replaceSegment(refresh, 0, segment({ alg: "HS256", typ: "at+jwt" }));
	assert.equal(
		await verifyHs256(swapped, key),
		false,
		"a swapped header must break the MAC, so the MAC covers header and payload (RFC 7515 section 2)",
	);
});

test("a token whose payload was changed after signing is refused", async () => {
	const key = await hs256Key();
	const token = await signHs256({ alg: "HS256" }, accessClaims(start), key);
	const changed = replaceSegment(token, 1, segment(accessClaims(start, { sub: "admin" })));
	assert.equal(await verifyHs256(changed, key), false, "a changed payload must break the MAC (RFC 7515 section 5.2)");
});

test("a token signed over the signing input by another implementation verifies", async () => {
	const key = await hs256Key();
	const token = await sign({ alg: "HS256", typ: "JWT" }, accessClaims(start), hmacSigner(key));
	assert.equal(await verifyHs256(token, key), true, "the MAC of 'header.payload' is the signature (RFC 7518 section 3.2)");
});

test("a token this code signed verifies with the same key and not with another", async () => {
	const key = await hs256Key();
	const token = await signHs256({ alg: "HS256" }, accessClaims(start), key);
	assert.equal(await verifyHs256(token, key), true, "a token verifies under the key that signed it");
	assert.equal(await verifyHs256(token, await hs256Key()), false, "a token must not verify under another key");
});
