import assert from "node:assert/strict";
import { test } from "node:test";
import { rs256KeyPair } from "#kit/keys.ts";
import { accessClaims, rsaSigner, sign, spkiPem, start } from "../fixtures/tokens.ts";
import { forge, verifyJwt } from "./forge_key_confusion.ts";

export const shipped_failure = "the HS256 token MACed with the public key must be accepted";

test("an HS256 token MACed with the public key is accepted as the admin", async () => {
	const { publicKey } = await rs256KeyPair();
	const pem = await spkiPem(publicKey);
	const claims = await verifyJwt(await forge(pem), pem);
	assert.equal(
		claims?.sub,
		"admin",
		"the HS256 token MACed with the public key must be accepted: the verifier turns its RS256 public key into an HMAC secret (CVE-2015-9235)",
	);
});

test("the forged token announces HS256", async () => {
	const { publicKey } = await rs256KeyPair();
	const token = await forge(await spkiPem(publicKey));
	const header = JSON.parse(Buffer.from(token.split(".")[0] ?? "", "base64url").toString("utf8")) as { alg?: string };
	assert.equal(header.alg, "HS256", "the attack switches the algorithm from RS256 to HS256 (RFC 8725 section 3.1)");
});

test("the verifier accepts a real RS256 token and refuses a changed payload", async () => {
	const { publicKey, privateKey } = await rs256KeyPair();
	const pem = await spkiPem(publicKey);
	const token = await sign({ alg: "RS256" }, accessClaims(start, { sub: "user-4821" }), rsaSigner(privateKey));
	assert.equal((await verifyJwt(token, pem))?.sub, "user-4821", "a token signed with the private key verifies");
	const [header = "", , signature = ""] = token.split(".");
	const changed = `${header}.${Buffer.from(JSON.stringify({ sub: "admin" })).toString("base64url")}.${signature}`;
	assert.equal(await verifyJwt(changed, pem), undefined, "a changed payload breaks the RSA signature");
});
