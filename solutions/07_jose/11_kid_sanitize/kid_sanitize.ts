// "kid" is a hint the attacker writes, and a lookup that builds a file path,
// SQL text or an LDAP filter from it runs the attacker's input. Here the key
// is read from a file named by kid, so "../public/robots.txt" selects a file
// everyone can read, and the attacker MACs a token with its contents.
// RFC 8725 section 3.10: applications "should ensure that this does not
// create SQL or LDAP injection vulnerabilities by validating and/or
// sanitizing the received value".
//
//	/^[0-9a-f]+$/.test(hex); // an allowlist of characters, checked first
//
// TODO:
//  1. Refuse a kid that is not 1 to 64 letters, digits, "_" or "-", before
//     any file is read.

import { Buffer } from "node:buffer";
import { posix } from "node:path";

type Json = Record<string, unknown>;

export type ReadFile = (path: string) => Promise<string | undefined>;

const keysDir = "/srv/keys";
const encoder = new TextEncoder();

function decodeSegment(segment: string): Json {
	try {
		return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Json;
	} catch {
		return {};
	}
}

export async function verifyJwt(token: string, readFile: ReadFile): Promise<Json | undefined> {
	const [encodedHeader = "", encodedPayload = "", encodedSignature = ""] = token.split(".");
	const header = decodeSegment(encodedHeader);
	if (header.alg !== "HS256" || typeof header.kid !== "string") return undefined;
	if (!/^[A-Za-z0-9_-]{1,64}$/.test(header.kid)) return undefined;
	const secret = await readFile(posix.join(keysDir, header.kid));
	if (secret === undefined) return undefined;
	const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
	const signature = new Uint8Array(Buffer.from(encodedSignature, "base64url"));
	const valid = await crypto.subtle.verify("HMAC", key, signature, encoder.encode(`${encodedHeader}.${encodedPayload}`));
	return valid ? decodeSegment(encodedPayload) : undefined;
}
