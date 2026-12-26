import assert from "node:assert/strict";
import { test } from "node:test";
import { rs256KeyPair } from "#kit/keys.ts";
import { accessClaims, issuer, rsaSigner, secretSigner, sign, spkiPem, start } from "../fixtures/tokens.ts";
import { verifyJwt } from "./algorithm_allowlist.ts";

export const shipped_failure = "is not in the caller's allowlist";

const options = { algorithms: ["RS256"], issuer };

test("an HS256 token MACed with the public key is refused when the caller allows RS256 only", async () => {
	const { publicKey } = await rs256KeyPair();
	const pem = await spkiPem(publicKey);
	const forged = await sign({ alg: "HS256" }, accessClaims(start, { sub: "admin" }), await secretSigner(new TextEncoder().encode(pem)));
	assert.equal(
		await verifyJwt(forged, pem, options),
		undefined,
		"HS256 is not in the caller's allowlist, so it must be refused (RFC 8725 section 3.1, CVE-2015-9235)",
	);
});

test("a token with a valid RS256 signature is accepted", async () => {
	const { publicKey, privateKey } = await rs256KeyPair();
	const token = await sign({ alg: "RS256" }, accessClaims(start), rsaSigner(privateKey));
	assert.ok(await verifyJwt(token, await spkiPem(publicKey), options), "RS256 is in the allowlist and the signature is valid");
});

test("a valid token is refused when its algorithm is not in the caller's list", async () => {
	const { publicKey, privateKey } = await rs256KeyPair();
	const token = await sign({ alg: "RS256" }, accessClaims(start), rsaSigner(privateKey));
	const pem = await spkiPem(publicKey);
	assert.equal(
		await verifyJwt(token, pem, { algorithms: ["ES256"], issuer }),
		undefined,
		"a caller that allows only ES256 refuses RS256, valid signature or not (RFC 8725 section 3.1)",
	);
});
