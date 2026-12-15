import assert from "node:assert/strict";
import { test } from "node:test";
import { es256KeyPair } from "#kit/keys.ts";
import { accessClaims, ecdsaSigner, sign, start } from "../fixtures/tokens.ts";
import { verifyJwt } from "./embedded_jwk.ts";

export const shipped_failure = "a key the token carries must not be used";

test("a token signed by a key it carries is refused", async () => {
	const trusted = await es256KeyPair();
	const attacker = await es256KeyPair();
	const jwk = await crypto.subtle.exportKey("jwk", attacker.publicKey);
	const forged = await sign({ alg: "ES256", jwk }, accessClaims(start, { sub: "admin" }), ecdsaSigner(attacker.privateKey));
	const claims = await verifyJwt(forged, await crypto.subtle.exportKey("jwk", trusted.publicKey));
	assert.equal(
		claims,
		undefined,
		"a key the token carries must not be used: it proves nothing about who signed (RFC 7515 section 10.3, CVE-2018-0114)",
	);
});

test("a token signed by the configured key is accepted, with or without a jwk header", async () => {
	const trusted = await es256KeyPair();
	const publicJwk = await crypto.subtle.exportKey("jwk", trusted.publicKey);
	const plain = await sign({ alg: "ES256" }, accessClaims(start), ecdsaSigner(trusted.privateKey));
	assert.ok(await verifyJwt(plain, publicJwk), "the configured key verifies its own tokens");
	const withJwk = await sign({ alg: "ES256", jwk: publicJwk }, accessClaims(start), ecdsaSigner(trusted.privateKey));
	assert.ok(await verifyJwt(withJwk, publicJwk), "a jwk header is ignored, and the configured key still verifies");
});

test("a token signed by another key is refused", async () => {
	const trusted = await es256KeyPair();
	const other = await es256KeyPair();
	const token = await sign({ alg: "ES256" }, accessClaims(start), ecdsaSigner(other.privateKey));
	assert.equal(
		await verifyJwt(token, await crypto.subtle.exportKey("jwk", trusted.publicKey)),
		undefined,
		"a signature from another key must be refused (RFC 7515 section 5.2)",
	);
});
