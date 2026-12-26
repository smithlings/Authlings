import assert from "node:assert/strict";
import { test } from "node:test";
import { toBase64url } from "#kit/authenticator.ts";
import { encodeCbor } from "#kit/cbor.ts";
import { coseKeyToJwk } from "./cose_key_checks.ts";

export const shipped_failure = "a COSE key whose kty and crv do not fit its alg must be refused";

const x = Uint8Array.fromHex("65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d");
const y = Uint8Array.fromHex("1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c");
const ed = Uint8Array.fromHex("44e06ddd331c36a8dc667bab52bcae63486c916aa5e339e6acebaa84934bf832");

function key(kty: number, alg: number, crv: number, withY = true): Uint8Array {
	const entries: [number, number | Uint8Array][] = [
		[1, kty],
		[3, alg],
		[-1, crv],
		[-2, kty === 2 ? x : ed],
	];
	if (withY) entries.push([-3, y]);
	return encodeCbor(new Map(entries));
}

test("the WebAuthn Level 3 section 6.5.1.1 ES256 key becomes the P-256 JWK of its coordinates", async () => {
	const hex =
		"a5010203262001215820 65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d 225820 1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c";
	const jwk = coseKeyToJwk(Uint8Array.fromHex(hex.replaceAll(" ", "")));
	assert.deepEqual(jwk, { kty: "EC", crv: "P-256", x: toBase64url(x), y: toBase64url(y) });
	await assert.doesNotReject(
		crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]),
		"WebCrypto must import the JWK",
	);
});

test("an Ed25519 key becomes an OKP JWK", () => {
	assert.deepEqual(coseKeyToJwk(key(1, -8, 6, false)), { kty: "OKP", crv: "Ed25519", x: toBase64url(ed) });
});

test("an ES256 key that names another curve or key type is refused", () => {
	for (const [kty, crv] of [
		[2, 6],
		[1, 1],
		[1, 6],
		[2, 2],
	] as const) {
		assert.throws(
			() => coseKeyToJwk(key(kty, -7, crv)),
			`a COSE key whose kty and crv do not fit its alg must be refused: alg -7 with kty ${kty} and crv ${crv} (RFC 9053 section 7.1)`,
		);
	}
});

test("an EdDSA key that names another curve or key type is refused", () => {
	for (const [kty, crv] of [
		[2, 1],
		[1, 1],
		[2, 6],
	] as const) {
		assert.throws(
			() => coseKeyToJwk(key(kty, -8, crv, false)),
			`alg -8 with kty ${kty} and crv ${crv} must be refused (RFC 9053 section 7.1)`,
		);
	}
});

test("an algorithm the relying party does not verify is refused", () => {
	assert.throws(() => coseKeyToJwk(key(2, -257, 1)), "alg -257 is not supported here");
});
