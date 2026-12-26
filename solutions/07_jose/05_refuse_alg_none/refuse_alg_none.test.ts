import assert from "node:assert/strict";
import { test } from "node:test";
import { hs256Key } from "#kit/keys.ts";
import { accessClaims, hmacSigner, sign, start, unsigned } from "../fixtures/tokens.ts";
import { verifyJwt } from "./refuse_alg_none.ts";

export const shipped_failure = "must be refused in any letter case";

const claims = accessClaims(start, { sub: "admin" });

test("an unsigned token is refused whatever the letter case of none", async () => {
	const key = await hs256Key();
	for (const alg of ["none", "None", "NONE", "nOnE", "noNE"]) {
		assert.equal(
			await verifyJwt(unsigned({ alg }, claims), key),
			undefined,
			`alg ${alg} must be refused in any letter case (RFC 7518 section 3.6, RFC 8725bis draft -10 section 2.11)`,
		);
	}
});

test("alg none is refused even when a signature is attached", async () => {
	const key = await hs256Key();
	for (const alg of ["none", "nOnE"]) {
		assert.equal(
			await verifyJwt(unsigned({ alg }, claims, "c2lnbmF0dXJl"), key),
			undefined,
			`alg ${alg} with a signature must be refused (RFC 8725 section 3.2)`,
		);
	}
});

test("a token with a valid HS256 signature is accepted", async () => {
	const key = await hs256Key();
	const token = await sign({ alg: "HS256" }, claims, hmacSigner(key));
	assert.equal((await verifyJwt(token, key))?.sub, "admin", "a signed token still verifies");
});

test("a token with HS256 and an empty signature is refused", async () => {
	assert.equal(
		await verifyJwt(unsigned({ alg: "HS256" }, claims), await hs256Key()),
		undefined,
		"an empty MAC does not match (RFC 7515 section 5.2)",
	);
});
