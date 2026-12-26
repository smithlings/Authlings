import assert from "node:assert/strict";
import { test } from "node:test";
import { hs256Key } from "#kit/keys.ts";
import { verifyJwt } from "./compact_serialization_only.ts";

export const shipped_failure = "a JSON-serialized JWS is not a JWT";

const encoder = new TextEncoder();
const b64 = (value: object): string => encoder.encode(JSON.stringify(value)).toBase64({ alphabet: "base64url", omitPadding: true });

async function sign(key: CryptoKey, claims: object): Promise<string> {
	const input = `${b64({ alg: "HS256", typ: "JWT" })}.${b64(claims)}`;
	const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(input)));
	return `${input}.${mac.toBase64({ alphabet: "base64url", omitPadding: true })}`;
}

// The shape of CVE-2022-39227: a real signature in the JSON serialization,
// plus a member whose value puts forged claims between two dots.
function polyglot(genuine: string, forged: object): string {
	const [header, payload, signature] = genuine.split(".");
	return JSON.stringify({ protected: header, payload, signature, comment: `.${b64(forged)}.` });
}

test("a compact JWT signed with the key is accepted", async () => {
	const key = await hs256Key();
	const token = await sign(key, { iss: "https://as.example.com", sub: "alice" });
	assert.deepEqual(await verifyJwt(token, key), { iss: "https://as.example.com", sub: "alice" }, "a valid compact JWT must verify");
});

test("a JSON-serialized token carrying forged claims is refused", async () => {
	const key = await hs256Key();
	const genuine = await sign(key, { iss: "https://as.example.com", sub: "mallory" });
	const attack = polyglot(genuine, { iss: "https://as.example.com", sub: "admin" });
	assert.equal(
		await verifyJwt(attack, key),
		undefined,
		"a JSON-serialized JWS is not a JWT; braces and quotes MUST be rejected (RFC 8725bis draft -10 section 3.14, CVE-2022-39227)",
	);
});

test("a JSON-serialized token is refused even with valid claims", async () => {
	const key = await hs256Key();
	const genuine = await sign(key, { sub: "alice" });
	const [header, payload, signature] = genuine.split(".");
	const json = JSON.stringify({ protected: header, payload, signature });
	assert.equal(await verifyJwt(json, key), undefined, "JWTs use the compact serialization only (RFC 7519 section 1)");
});

test("padding, spaces and extra segments are not compact", async () => {
	const key = await hs256Key();
	const token = await sign(key, { sub: "alice" });
	for (const bad of [`${token}=`, ` ${token}`, `${token}.`, `${token}.e30`, token.replace(".", "..")]) {
		assert.equal(
			await verifyJwt(bad, key),
			undefined,
			`${JSON.stringify(bad.slice(-12))} is not a compact JWT (RFC 8725bis draft -10 section 3.14)`,
		);
	}
});

test("a token signed with another key is refused", async () => {
	const token = await sign(await hs256Key(), { sub: "alice" });
	assert.equal(await verifyJwt(token, await hs256Key()), undefined, "the signature must verify (RFC 7515 section 5.2)");
});
