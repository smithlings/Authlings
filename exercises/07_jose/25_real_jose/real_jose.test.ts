import assert from "node:assert/strict";
import { afterEach, beforeEach, mock, test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { es256KeyPair, hs256Key } from "#kit/keys.ts";
import {
	accessClaims,
	b64url,
	ecdsaSigner,
	hmacSigner,
	type Json,
	replaceSegment,
	secretSigner,
	segment,
	sign,
	start,
	unsigned,
} from "../fixtures/tokens.ts";
import { createVerifier, jwksUri } from "./real_jose.ts";

export const shipped_failure = "a token from another issuer must be refused";

// jose reads Date.now() for its key cache, so Date follows the virtual clock.
beforeEach(() => mock.timers.enable({ apis: ["Date"], now: start }));
afterEach(() => mock.timers.reset());

const header = { alg: "ES256", kid: "key-1", typ: "at+jwt" };

interface World {
	verify: (token: string) => Promise<unknown>;
	advance: (ms: number) => void;
	fetches: () => number;
	publish: (keys: Json[] | undefined) => void;
	privateKey: CryptoKey;
	jwk: Json;
}

async function world(): Promise<World> {
	const pair = await es256KeyPair();
	const jwk: Json = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "key-1", alg: "ES256", use: "sig" };
	let keys: Json[] | undefined = [jwk];
	let count = 0;
	const clock = createClock(start);
	const verify = createVerifier(async (url, init) => {
		count += 1;
		assert.equal(url, jwksUri, "the key set is fetched from the configured URI only");
		assert.equal(init.redirect, "manual", "jose does not follow redirects");
		return keys === undefined ? new Response("down", { status: 503 }) : Response.json({ keys });
	}, clock.now);
	return {
		verify,
		advance: (ms) => {
			clock.advance(ms);
			mock.timers.setTime(clock.now());
		},
		fetches: () => count,
		publish: (next) => {
			keys = next;
		},
		privateKey: pair.privateKey,
		jwk,
	};
}

async function token(w: World, claims: Json = accessClaims(start), head: Json = header): Promise<string> {
	return sign(head, claims, ecdsaSigner(w.privateKey));
}

test("a token from another issuer is refused", async () => {
	const w = await world();
	await assert.rejects(
		w.verify(await token(w, accessClaims(start, { iss: "https://auth.example.com.attacker.invalid" }))),
		"a token from another issuer must be refused: set issuer in jwtVerify (RFC 9068 section 4)",
	);
});

test("a token for another audience is refused", async () => {
	const w = await world();
	await assert.rejects(
		w.verify(await token(w, accessClaims(start, { aud: "https://billing.example.com" }))),
		"a token for another resource server must be refused: set audience (RFC 7519 section 4.1.3)",
	);
});

test("a refresh token or ID token signed by the same key is refused", async () => {
	const w = await world();
	for (const typ of ["refresh+jwt", "JWT"]) {
		await assert.rejects(
			w.verify(await token(w, accessClaims(start), { ...header, typ })),
			`typ ${typ} is not an access token: set typ (RFC 9068 section 4, RFC 8725 section 3.12)`,
		);
	}
	await assert.rejects(
		w.verify(await token(w, accessClaims(start), { alg: "ES256", kid: "key-1" })),
		"a token without typ is refused when typ is set",
	);
});

test("a token without exp is refused", async () => {
	const w = await world();
	const claims = accessClaims(start, { exp: undefined });
	await assert.rejects(
		w.verify(await token(w, claims)),
		"a token that never expires must be refused: add exp to requiredClaims (RFC 7519 section 4.1.4)",
	);
});

test("a key the issuer removed stops being trusted when the cache expires", async () => {
	const w = await world();
	const old = await token(w);
	await w.verify(old);
	w.publish([{ ...w.jwk, kid: "key-2" }]);
	w.advance(60 * 60 * 1000);
	await assert.rejects(
		w.verify(await token(w, accessClaims(start + 3_600_000))),
		"cacheMaxAge must be finite so a removed key leaves the cache (OpenID Connect Core section 10.1.1)",
	);
});

test("when the key set cannot be fetched after the cache expires the token is refused", async () => {
	const w = await world();
	await w.verify(await token(w));
	w.publish(undefined);
	w.advance(60 * 60 * 1000);
	await assert.rejects(w.verify(await token(w, accessClaims(start + 3_600_000))), "an expired cache and a failed fetch fail closed");
});

test("a valid access token is accepted", async () => {
	const w = await world();
	assert.equal(
		(await w.verify(await token(w))) !== undefined,
		true,
		"a token with the right issuer, audience, typ and a valid signature is accepted",
	);
});

test("jose refuses alg none, in any letter case, by default", async () => {
	const w = await world();
	for (const alg of ["none", "nOnE"])
		await assert.rejects(
			w.verify(unsigned({ alg, typ: "at+jwt" }, accessClaims(start))),
			`alg ${alg} must be refused (RFC 7518 section 3.6)`,
		);
});

test("jose refuses an HS256 token MACed with a key from the key set", async () => {
	const w = await world();
	const forged = await sign(
		{ alg: "HS256", kid: "key-1", typ: "at+jwt" },
		accessClaims(start),
		await secretSigner(new TextEncoder().encode(JSON.stringify(w.jwk))),
	);
	await assert.rejects(w.verify(forged), "an EC key never verifies an HMAC (RFC 8725 section 3.1)");
	const other = await sign({ alg: "HS256", kid: "key-1", typ: "at+jwt" }, accessClaims(start), hmacSigner(await hs256Key()));
	await assert.rejects(w.verify(other));
});

test("jose ignores jwk and jku headers and refuses unknown crit", async () => {
	const w = await world();
	const attacker = await es256KeyPair();
	const attackerJwk = await crypto.subtle.exportKey("jwk", attacker.publicKey);
	const embedded = await sign({ ...header, jwk: attackerJwk }, accessClaims(start), ecdsaSigner(attacker.privateKey));
	await assert.rejects(w.verify(embedded), "a key the token carries must not be used (RFC 7515 section 10.3)");
	const jku = await sign({ ...header, jku: "https://attacker.invalid/jwks.json" }, accessClaims(start), ecdsaSigner(attacker.privateKey));
	await assert.rejects(w.verify(jku), "a jku URL is never fetched (RFC 8725 section 3.10)");
	const crit = await token(w, accessClaims(start), { ...header, crit: ["x-risk-policy"], "x-risk-policy": "deny-export" });
	await assert.rejects(w.verify(crit), "an unknown critical header is refused (RFC 7515 section 4.1.11)");
});

test("jose refuses an all-zero ES256 signature and a re-signed payload", async () => {
	const w = await world();
	await assert.rejects(
		w.verify(`${segment(header)}.${segment(accessClaims(start, { sub: "admin" }))}.${b64url(new Uint8Array(64))}`),
		"r = s = 0 must be refused (FIPS 186-5 section 6.4.2)",
	);
	const good = await token(w);
	await assert.rejects(
		w.verify(replaceSegment(good, 1, segment(accessClaims(start, { sub: "admin" })))),
		"a changed payload breaks the signature",
	);
});

test("jose refuses an oct key in the key set", async () => {
	const w = await world();
	const secret = crypto.getRandomValues(new Uint8Array(32));
	w.publish([{ kty: "oct", kid: "key-1", k: b64url(secret), alg: "HS256" }]);
	const forged = await sign({ alg: "HS256", kid: "key-1", typ: "at+jwt" }, accessClaims(start), await secretSigner(secret));
	await assert.rejects(w.verify(forged), "a symmetric key from a public key set must not verify tokens (RFC 7517 section 9.2)");
});

test("a flood of unknown kids costs at most one extra fetch", async () => {
	const w = await world();
	await w.verify(await token(w));
	for (let i = 0; i < 20; i++) await assert.rejects(w.verify(await token(w, accessClaims(start), { ...header, kid: `random-${i}` })));
	assert.ok(
		w.fetches() <= 2,
		`jose waits for the cooldown before refetching on an unknown kid, so 20 tokens caused ${w.fetches()} fetches`,
	);
});
