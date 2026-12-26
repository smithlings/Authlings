import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { es256KeyPair } from "#kit/keys.ts";
import { accessClaims, ecdsaSigner, replaceSegment, respell, sign, start } from "../fixtures/tokens.ts";
import { authorize, bearerToken } from "./mixed_access_token.ts";

export const shipped_failure = "a single b64token follows the Bearer scheme";

const header = { alg: "ES256", kid: "key-1", typ: "at+jwt" };

async function server(): Promise<{
	call: (authorization: string | null) => Promise<Response>;
	mint: (claims?: Record<string, unknown> | string) => Promise<string>;
	clock: ReturnType<typeof createClock>;
}> {
	const { publicKey, privateKey } = await es256KeyPair();
	const clock = createClock(start);
	const keys = [{ ...(await crypto.subtle.exportKey("jwk", publicKey)), kid: "key-1" }];
	return {
		clock,
		call: (authorization) =>
			authorize(
				new Request("https://api.example.com/orders", authorization === null ? {} : { headers: { Authorization: authorization } }),
				{ keys, now: clock.now },
			),
		mint: (claims = accessClaims(start, { sub: "user-4821" })) => sign(header, claims, ecdsaSigner(privateKey)),
	};
}

test("a single b64token follows the Bearer scheme", () => {
	for (const value of [
		"Bearer a.b.c d.e.f",
		"Bearer a.b.c, Basic dXNlcjpwYXNz",
		'Bearer a.b.c"',
		"Bearer",
		"Bearer ",
		"Basic dXNlcjpwYXNz",
		null,
	]) {
		assert.equal(
			bearerToken(value),
			undefined,
			`a single b64token follows the Bearer scheme: ${JSON.stringify(value)} is refused (RFC 6750 section 2.1)`,
		);
	}
	assert.equal(bearerToken("Bearer abc-._~+/="), "abc-._~+/=", "every character of b64token is allowed");
	assert.equal(bearerToken("bearer abc"), "abc", "the scheme name is case-insensitive (RFC 9110 section 11.1)");
});

test("a re-spelled signature is refused", async () => {
	const { call, mint } = await server();
	const token = await mint();
	assert.equal((await call(`Bearer ${token}`)).status, 200, "the token as minted is accepted");
	const signature = token.split(".")[2] ?? "";
	const copy = replaceSegment(token, 2, respell(signature));
	assert.equal(
		(await call(`Bearer ${copy}`)).status,
		401,
		"a signature in another spelling must be refused: segments are decoded strictly (RFC 7515 section 5.2, RFC 4648 section 3.5)",
	);
});

test("a payload with a repeated member is refused", async () => {
	const { call, mint } = await server();
	const text = JSON.stringify(accessClaims(start, { sub: "user-4821" }))
		.replace(/^\{/, '{"scope":"read",')
		.replace(/\}$/, ',"scope":"admin"}');
	const token = await mint(text);
	assert.equal(
		(await call(`Bearer ${token}`)).status,
		401,
		"a payload with two scope members must be refused: parsers disagree about which one counts (RFC 8259 section 4)",
	);
});

test("the claims are still checked", async () => {
	const { call, mint, clock } = await server();
	assert.equal(
		(await call(`Bearer ${await mint(accessClaims(start, { aud: "https://billing.example.com" }))}`)).status,
		401,
		"another audience is refused (RFC 7519 section 4.1.3)",
	);
	assert.equal(
		(await call(`Bearer ${await mint(accessClaims(start, { iss: "https://auth.example.com.attacker.invalid" }))}`)).status,
		401,
		"another issuer is refused (RFC 9068 section 4)",
	);
	clock.advance(601_000);
	assert.equal(
		(await call(`Bearer ${await mint(accessClaims(start))}`)).status,
		401,
		"an expired token is refused (RFC 7519 section 4.1.4)",
	);
	assert.equal((await call(null)).status, 401, "no credentials, no access");
});

test("a valid token gives its subject", async () => {
	const { call, mint } = await server();
	const response = await call(`Bearer ${await mint()}`);
	assert.deepEqual(await response.json(), { sub: "user-4821" }, "the subject of a valid token is returned");
});
