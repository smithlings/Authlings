import assert from "node:assert/strict";
import { test } from "node:test";
import { es256KeyPair } from "#kit/keys.ts";
import { accessClaims, b64url, ecdsaSigner, sign, start, unsigned } from "../fixtures/tokens.ts";
import { verifyEs256 } from "./psychic_signature.ts";

export const shipped_failure = "an all-zero ECDSA signature must be refused";

test("a signature of 64 zero bytes is refused", async () => {
	const { publicKey } = await es256KeyPair();
	const forged = unsigned({ alg: "ES256" }, accessClaims(start, { sub: "admin" }), b64url(new Uint8Array(64)));
	const claims = await verifyEs256(forged, await crypto.subtle.exportKey("jwk", publicKey));
	assert.equal(
		claims,
		undefined,
		"an all-zero ECDSA signature must be refused: r and s must be in [1, n - 1] (FIPS 186-5 section 6.4.2 step 1, CVE-2022-21449)",
	);
});

test("a zero r or a zero s is refused", async () => {
	const { publicKey, privateKey } = await es256KeyPair();
	const jwk = await crypto.subtle.exportKey("jwk", publicKey);
	const real = Buffer.from((await sign({ alg: "ES256" }, accessClaims(start), ecdsaSigner(privateKey))).split(".")[2] ?? "", "base64url");
	for (const [name, bytes] of [
		["r", Buffer.concat([Buffer.alloc(32), real.subarray(32)])],
		["s", Buffer.concat([real.subarray(0, 32), Buffer.alloc(32)])],
	] as const) {
		const token = unsigned({ alg: "ES256" }, accessClaims(start), b64url(bytes));
		assert.equal(
			await verifyEs256(token, jwk),
			undefined,
			`a signature with ${name} = 0 is out of range (FIPS 186-5 section 6.4.2 step 1)`,
		);
	}
});

test("a signature from the key verifies, and a changed payload does not", async () => {
	const { publicKey, privateKey } = await es256KeyPair();
	const jwk = await crypto.subtle.exportKey("jwk", publicKey);
	const token = await sign({ alg: "ES256" }, accessClaims(start, { sub: "user-4821" }), ecdsaSigner(privateKey));
	assert.equal((await verifyEs256(token, jwk))?.sub, "user-4821", "a genuine ES256 signature verifies");
	const [header = "", , signature = ""] = token.split(".");
	const changed = `${header}.${b64url(JSON.stringify(accessClaims(start, { sub: "admin" })))}.${signature}`;
	assert.equal(await verifyEs256(changed, jwk), undefined, "a changed payload breaks the signature");
});
