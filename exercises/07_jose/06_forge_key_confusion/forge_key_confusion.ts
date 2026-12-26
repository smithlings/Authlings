// I AM NOT DONE

// A verifier that lets the token choose between RS256 and HS256 holds one
// key for both. For RS256 that key is public, and for HS256 it becomes the
// shared secret, so anyone who has the public key can MAC a token with it:
// CVE-2015-9235 (jsonwebtoken before 4.2.2) and CVE-2016-5431 (PHP JOSE
// before 2.2.1). RFC 7515 section 10.3: key management "must authenticate
// the origin of the key", and a public key authenticates nothing for a MAC.
//
//	await crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
//
// TODO:
//  1. forge() already MACs a token for "admin" with the bytes of the public
//     key PEM text. Set its alg header so verifyJwt takes the HMAC path
//     and accepts it.

import { Buffer } from "node:buffer";
import { secretSigner, sign } from "../fixtures/tokens.ts";

type Json = Record<string, unknown>;

const encoder = new TextEncoder();

function decodeSegment(segment: string): Json {
	try {
		return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;
	} catch {
		return {};
	}
}

function derFromPem(pem: string): Uint8Array<ArrayBuffer> {
	const body = pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
	return new Uint8Array(Buffer.from(body, "base64"));
}

/** The vulnerable verifier: one configured key, and the token's alg picks how it is used. Do not edit it. */
export async function verifyJwt(token: string, publicKeyPem: string): Promise<Json | undefined> {
	const [encodedHeader = "", encodedPayload = "", signature = ""] = token.split(".");
	const header = decodeSegment(encodedHeader);
	const input = encoder.encode(`${encodedHeader}.${encodedPayload}`);
	const mac = Buffer.from(signature, "base64url");
	if (header.alg === "RS256") {
		const key = await crypto.subtle.importKey("spki", derFromPem(publicKeyPem), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, [
			"verify",
		]);
		return (await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, mac, input)) ? decodeSegment(encodedPayload) : undefined;
	}
	if (header.alg === "HS256") {
		const key = await crypto.subtle.importKey("raw", encoder.encode(publicKeyPem), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
		return (await crypto.subtle.verify("HMAC", key, mac, input)) ? decodeSegment(encodedPayload) : undefined;
	}
	return undefined;
}

export async function forge(publicKeyPem: string): Promise<string> {
	const signer = await secretSigner(encoder.encode(publicKeyPem));
	return sign({ alg: "RS256", typ: "JWT" }, { sub: "admin" }, signer);
}
