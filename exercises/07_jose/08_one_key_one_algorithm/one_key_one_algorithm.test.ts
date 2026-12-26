import assert from "node:assert/strict";
import { test } from "node:test";
import { rs256KeyPair } from "#kit/keys.ts";
import { accessClaims, rsaSigner, secretSigner, sign, spkiPem, start } from "../fixtures/tokens.ts";
import { type KeyEntry, verifyJwt } from "./one_key_one_algorithm.ts";

export const shipped_failure = "a key must be used with one algorithm only";

async function keyring(): Promise<{ keys: Map<string, KeyEntry>; pem: string; secret: string; privateKey: CryptoKey }> {
	const { publicKey, privateKey } = await rs256KeyPair();
	const pem = await spkiPem(publicKey);
	const secret = crypto.randomUUID();
	const keys = new Map<string, KeyEntry>([
		["api-key-1", { alg: "RS256", material: pem }],
		["partner-key-1", { alg: "HS256", material: secret }],
	]);
	return { keys, pem, secret, privateKey };
}

test("an HS256 token that names the RSA key and is MACed with its PEM is refused", async () => {
	const { keys, pem } = await keyring();
	const forged = await sign(
		{ alg: "HS256", kid: "api-key-1" },
		accessClaims(start, { sub: "admin" }),
		await secretSigner(new TextEncoder().encode(pem)),
	);
	assert.equal(
		await verifyJwt(forged, keys),
		undefined,
		"a key must be used with one algorithm only: api-key-1 is an RS256 key (RFC 8725 section 3.1)",
	);
});

test("an RS256 token that names the partner's HMAC key is refused", async () => {
	const { keys, privateKey } = await keyring();
	const token = await sign({ alg: "RS256", kid: "partner-key-1" }, accessClaims(start), rsaSigner(privateKey));
	assert.equal(await verifyJwt(token, keys), undefined, "partner-key-1 is an HS256 secret and is never an RSA key");
});

test("each key still verifies tokens of its own algorithm", async () => {
	const { keys, privateKey, secret } = await keyring();
	const rsa = await sign({ alg: "RS256", kid: "api-key-1" }, accessClaims(start), rsaSigner(privateKey));
	const hmac = await sign(
		{ alg: "HS256", kid: "partner-key-1" },
		accessClaims(start),
		await secretSigner(new TextEncoder().encode(secret)),
	);
	assert.ok(await verifyJwt(rsa, keys), "RS256 with the RSA key verifies");
	assert.ok(await verifyJwt(hmac, keys), "HS256 with the partner secret verifies");
});
