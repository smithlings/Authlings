import assert from "node:assert/strict";
import { test } from "node:test";
import { hs256Key } from "#kit/keys.ts";
import { accessClaims, hmacSigner, sign, start } from "../fixtures/tokens.ts";
import { verifyAccessToken } from "./explicit_typing.ts";

export const shipped_failure = "a refresh token must not be accepted as an access token";

test("a refresh token signed by the same issuer is not an access token", async () => {
	const key = await hs256Key();
	const refresh = await sign({ alg: "HS256", typ: "refresh+jwt" }, accessClaims(start, { scope: "offline_access" }), hmacSigner(key));
	assert.equal(
		await verifyAccessToken(refresh, key),
		undefined,
		"a refresh token must not be accepted as an access token (RFC 9068 section 4, RFC 8725 section 3.12)",
	);
});

test("an ID token and a token without typ are not access tokens", async () => {
	const key = await hs256Key();
	const idToken = await sign({ alg: "HS256", typ: "JWT" }, accessClaims(start, { nonce: "n-0S6_WzA2Mj" }), hmacSigner(key));
	assert.equal(await verifyAccessToken(idToken, key), undefined, 'typ "JWT" is not the access token type (RFC 8725 section 3.11)');
	const untyped = await sign({ alg: "HS256" }, accessClaims(start), hmacSigner(key));
	assert.equal(await verifyAccessToken(untyped, key), undefined, "a token with no typ cannot be told apart from the other kinds");
});

test("an access token is accepted with either spelling of its type", async () => {
	const key = await hs256Key();
	for (const typ of ["at+jwt", "application/at+jwt"]) {
		const token = await sign({ alg: "HS256", typ }, accessClaims(start), hmacSigner(key));
		assert.ok(await verifyAccessToken(token, key), `typ ${typ} names an access token (RFC 9068 section 4)`);
	}
});

test("an access token signed by another key is refused", async () => {
	const token = await sign({ alg: "HS256", typ: "at+jwt" }, accessClaims(start), hmacSigner(await hs256Key()));
	assert.equal(await verifyAccessToken(token, await hs256Key()), undefined, "the signature still matters (RFC 7515 section 5.2)");
});
