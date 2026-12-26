import assert from "node:assert/strict";
import { test } from "node:test";
import { hs256Key } from "#kit/keys.ts";
import { accessClaims, hmacSigner, sign, start, unsigned } from "../fixtures/tokens.ts";
import { forge, verifyJwt } from "./forge_alg_none.ts";

export const shipped_failure = "the forged unsigned token must be accepted";

test("the forged unsigned token is accepted as the admin", async () => {
	const claims = await verifyJwt(forge(), await hs256Key());
	assert.equal(
		claims?.sub,
		"admin",
		"the forged unsigned token must be accepted: alg in another letter case passes the banned-name list (RFC 8725bis draft -10 section 2.11)",
	);
});

test("the forged token carries no signature", () => {
	assert.equal(forge().split(".")[2], "", "an Unsecured JWS uses the empty octet sequence as its signature (RFC 7518 section 3.6)");
});

test("the verifier does refuse the plain lower-case name", async () => {
	const claims = await verifyJwt(unsigned({ alg: "none" }, accessClaims(start, { sub: "admin" })), await hs256Key());
	assert.equal(claims, undefined, "the banned-name list catches the exact spelling none");
});

test("the verifier accepts a token signed with its key", async () => {
	const key = await hs256Key();
	const token = await sign({ alg: "HS256" }, accessClaims(start, { sub: "user-4821" }), hmacSigner(key));
	assert.equal((await verifyJwt(token, key))?.sub, "user-4821", "a token with a valid HMAC is accepted");
});
