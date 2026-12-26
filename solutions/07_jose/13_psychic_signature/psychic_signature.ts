// ECDSA verification starts by checking that r and s are in [1, n - 1]. Java
// 15 to 18 skipped it, and the signature r = 0, s = 0 verified for any
// message under any key: "psychic signatures", CVE-2022-21449. FIPS 186-5
// section 6.4.2, step 1: "Verify that both r and s are integers in the
// interval [1, n - 1]. Output "reject" if verification fails." p256.ts below
// does the arithmetic and leaves step 1 to its caller.
//
//	if (r < 1n || r >= n) return false;
//
// TODO:
//  1. In verifyEs256, refuse a signature whose r or s is outside [1, n - 1]
//     before calling verifyDigest.

import { Buffer } from "node:buffer";
import type { webcrypto } from "node:crypto";
import { bigIntFromBytes, n, verifyDigest } from "./p256.ts";

type Json = Record<string, unknown>;

const encoder = new TextEncoder();

function decodeSegment(segment: string): Json {
	try {
		return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;
	} catch {
		return {};
	}
}

/** Verifies an ES256 JWS: the signature is r and s as two 32-byte integers (RFC 7518 section 3.4). */
export async function verifyEs256(token: string, publicKey: webcrypto.JsonWebKey): Promise<Json | undefined> {
	const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] = token.split(".");
	if (decodeSegment(encodedHeader).alg !== "ES256") return undefined;
	const signature = Buffer.from(encodedSignature, "base64url");
	if (signature.length !== 64) return undefined;
	const r = bigIntFromBytes(signature.subarray(0, 32));
	const s = bigIntFromBytes(signature.subarray(32));
	if (r < 1n || r >= n || s < 1n || s >= n) return undefined;
	const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(`${encodedHeader}.${encodedPayload}`)));
	const x = bigIntFromBytes(Buffer.from(publicKey.x ?? "", "base64url"));
	const y = bigIntFromBytes(Buffer.from(publicKey.y ?? "", "base64url"));
	return verifyDigest({ x, y }, digest, r, s) ? decodeSegment(encodedPayload) : undefined;
}
