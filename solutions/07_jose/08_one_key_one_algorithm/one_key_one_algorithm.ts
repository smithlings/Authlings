// An allowlist is not enough when a service allows both RS256 and HS256,
// for example because a partner signs with a shared secret. A token that
// names HS256 and a kid whose key is an RSA public key gets that PEM text
// used as an HMAC secret. Blocking PEM headers does not close it: a list of
// them missed the PKCS#1 form (CVE-2017-11424, PyJWT), "ssh-ed25519"
// (CVE-2022-29217) and other public key formats (CVE-2023-48223, fast-jwt).
// RFC 8725 section 3.1: "each key MUST be used with exactly one algorithm,
// and this MUST be checked when the cryptographic operation is performed".
//
//	if (entry.alg !== alg) return undefined;
//
// TODO:
//  1. Refuse a token whose alg differs from the algorithm its key is
//     registered for.

import { Buffer } from "node:buffer";

type Json = Record<string, unknown>;

export interface KeyEntry {
	alg: "RS256" | "HS256";
	/** A public key PEM for RS256, the secret text for HS256. */
	material: string;
}

const allowed = ["HS256", "RS256"];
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

export async function verifyJwt(token: string, keys: ReadonlyMap<string, KeyEntry>): Promise<Json | undefined> {
	const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] = token.split(".");
	const header = decodeSegment(encodedHeader);
	const { alg, kid } = header;
	if (typeof alg !== "string" || !allowed.includes(alg) || typeof kid !== "string") return undefined;
	const entry = keys.get(kid);
	if (entry === undefined || entry.alg !== alg) return undefined;
	const input = encoder.encode(`${encodedHeader}.${encodedPayload}`);
	const signature = new Uint8Array(Buffer.from(encodedSignature, "base64url"));
	if (alg === "RS256") {
		const key = await crypto.subtle.importKey("spki", derFromPem(entry.material), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, [
			"verify",
		]);
		return (await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, signature, input)) ? decodeSegment(encodedPayload) : undefined;
	}
	const key = await crypto.subtle.importKey("raw", encoder.encode(entry.material), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
	return (await crypto.subtle.verify("HMAC", key, signature, input)) ? decodeSegment(encodedPayload) : undefined;
}
