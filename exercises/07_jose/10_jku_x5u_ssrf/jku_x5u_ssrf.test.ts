import assert from "node:assert/strict";
import type { webcrypto } from "node:crypto";
import { test } from "node:test";
import { es256KeyPair } from "#kit/keys.ts";
import { accessClaims, ecdsaSigner, sign, start } from "../fixtures/tokens.ts";
import { type FetchJwks, jwksUri, verifyJwt } from "./jku_x5u_ssrf.ts";

export const shipped_failure = "must not fetch a URL from the token";

async function world(): Promise<{
	requested: string[];
	fetchJwks: FetchJwks;
	trusted: webcrypto.CryptoKeyPair;
	attacker: webcrypto.CryptoKeyPair;
}> {
	const trusted = await es256KeyPair();
	const attacker = await es256KeyPair();
	const requested: string[] = [];
	const fetchJwks: FetchJwks = async (url) => {
		requested.push(url);
		const owner = url === jwksUri ? trusted : attacker;
		return { keys: [{ ...(await crypto.subtle.exportKey("jwk", owner.publicKey)), kid: "key-1" }] };
	};
	return { requested, fetchJwks, trusted, attacker };
}

test("a token that points jku at the attacker's key set is refused and the URL is never requested", async () => {
	const { requested, fetchJwks, attacker } = await world();
	const forged = await sign(
		{ alg: "ES256", kid: "key-1", jku: "https://attacker.invalid/jwks.json" },
		accessClaims(start, { sub: "admin" }),
		ecdsaSigner(attacker.privateKey),
	);
	const claims = await verifyJwt(forged, fetchJwks);
	assert.deepEqual(
		requested,
		[jwksUri],
		"the verifier must not fetch a URL from the token, only the configured jwksUri (RFC 8725 section 3.10)",
	);
	assert.equal(claims, undefined, "a key set the attacker hosts must not vouch for the attacker's token");
});

test("an internal address in jku is never requested", async () => {
	const { requested, fetchJwks, attacker } = await world();
	const forged = await sign(
		{ alg: "ES256", kid: "key-1", jku: "http://169.254.169.254/latest/meta-data/" },
		accessClaims(start),
		ecdsaSigner(attacker.privateKey),
	);
	await verifyJwt(forged, fetchJwks);
	assert.ok(!requested.some((url) => url.includes("169.254")), "a URL from the header must not be requested, whatever it points at");
});

test("a token signed by the configured key verifies through the configured URI", async () => {
	const { requested, fetchJwks, trusted } = await world();
	const token = await sign({ alg: "ES256", kid: "key-1" }, accessClaims(start), ecdsaSigner(trusted.privateKey));
	assert.ok(await verifyJwt(token, fetchJwks), "a valid token is accepted");
	assert.deepEqual(requested, [jwksUri]);
});
