import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { es256KeyPair } from "#kit/keys.ts";
import { signJwt } from "../fixtures/jws.ts";
import { me } from "./id_token_is_not_access_token.ts";

export const shipped_failure = "at+jwt";

const issuer = "https://id.example.com";
const clock = createClock(Date.UTC(2026, 11, 1));
const keys = await es256KeyPair();
const server = { issuer, audience: "shop-web", publicKey: keys.publicKey };

function claims(): Record<string, unknown> {
	const iat = Math.floor(clock.now() / 1000);
	return { iss: issuer, sub: "u-4821", aud: "shop-web", iat, exp: iat + 300 };
}

async function call(typ: string | undefined): Promise<Response> {
	const header = typ === undefined ? { alg: "ES256" } : { alg: "ES256", typ };
	const token = await signJwt(header, claims(), keys.privateKey);
	return me(new Request("https://api.example.com/me", { headers: { authorization: `Bearer ${token}` } }), server, clock.now);
}

test("an access token with typ at+jwt is accepted", async () => {
	const response = await call("at+jwt");
	assert.equal(response.status, 200, "a JWT access token carries typ at+jwt (RFC 9068 section 2.1)");
	assert.equal(await response.text(), "u-4821");
});

test("typ application/at+jwt is accepted too", async () => {
	assert.equal((await call("application/at+jwt")).status, 200, "RFC 9068 section 4 accepts both spellings");
});

test("an ID token is refused as a bearer token", async () => {
	assert.equal((await call("JWT")).status, 401, "an ID token has typ JWT and the API must require at+jwt (RFC 9068 section 4)");
});

test("a token with no typ is refused", async () => {
	assert.equal((await call(undefined)).status, 401, "a header without typ is not at+jwt, so the token is refused (RFC 9068 section 4)");
});
