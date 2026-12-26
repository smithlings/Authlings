import assert from "node:assert/strict";
import { test } from "node:test";
import { es256KeyPair } from "#kit/keys.ts";
import { accessClaims, b64url, ecdsaSigner, secretSigner, sign, start } from "../fixtures/tokens.ts";
import { verifyJwt } from "./jwks_symmetric_keys.ts";

export const shipped_failure = "a symmetric key from a public JWKS must not verify tokens";

test("a token MACed with an oct key published in the JWKS is refused", async () => {
	const secret = crypto.getRandomValues(new Uint8Array(32));
	const { publicKey } = await es256KeyPair();
	const jwks = {
		keys: [
			{ ...(await crypto.subtle.exportKey("jwk", publicKey)), kid: "es-1" },
			{ kty: "oct", kid: "hs-1", k: b64url(secret) },
		],
	};
	const forged = await sign({ alg: "HS256", kid: "hs-1" }, accessClaims(start, { sub: "admin" }), await secretSigner(secret));
	assert.equal(
		await verifyJwt(forged, jwks),
		undefined,
		"a symmetric key from a public JWKS must not verify tokens: anyone can read the secret (RFC 7517 section 9.2)",
	);
});

test("a token signed by an EC key in the JWKS is accepted", async () => {
	const { publicKey, privateKey } = await es256KeyPair();
	const jwks = { keys: [{ ...(await crypto.subtle.exportKey("jwk", publicKey)), kid: "es-1" }] };
	const token = await sign({ alg: "ES256", kid: "es-1" }, accessClaims(start, { sub: "user-4821" }), ecdsaSigner(privateKey));
	assert.equal((await verifyJwt(token, jwks))?.sub, "user-4821", "the issuer's public key verifies its tokens");
});

test("a token signed by another key is refused", async () => {
	const { publicKey } = await es256KeyPair();
	const other = await es256KeyPair();
	const jwks = { keys: [{ ...(await crypto.subtle.exportKey("jwk", publicKey)), kid: "es-1" }] };
	const token = await sign({ alg: "ES256", kid: "es-1" }, accessClaims(start), ecdsaSigner(other.privateKey));
	assert.equal(await verifyJwt(token, jwks), undefined, "a signature from a key that is not in the set must be refused");
});
