// A payment provider signs its webhooks with an HTTP message signature that
// covers the Content-Digest header, so the body is protected only if the
// receiver recomputes the digest. RFC 9530 section 6.1: "an on-path malicious
// actor can either remove a digest value entirely or substitute it with a new
// digest value computed over manipulated representation data or content."
// The receiver also records nonces (RFC 9421 section 7.2.2) and compares the
// MAC in constant time (RFC 7518 section 3.2). contentDigest(body) in the
// shared helper builds the header value for a body.
//
//	contentDigest('{"hello": "world"}'); // sha-256=:...:
//
// TODO:
//  1. Refuse a request whose Content-Digest is not the digest of its body.
//  2. Record the keyid and nonce of an accepted request, so a replay fails.
//  3. Compare the MAC with crypto.timingSafeEqual instead of Buffer.equals.
import { Buffer } from "node:buffer";
import crypto from "node:crypto";
import type { Json } from "../jws/jws.ts";
import { contentDigest, parseSignature, parseSignatureInput, signatureBase } from "../message_signatures/http_signature.ts";

export interface Receiver {
	key: CryptoKey;
	keyid: string;
	seen: Set<string>;
	now: () => number;
	onEvent: (event: Json) => void;
}

const required = ["@method", "@path", "content-digest"];
const maxAgeSeconds = 300;

export function createReceiver(receiver: Receiver): (request: Request) => Promise<Response> {
	const refuse = (): Response => new Response(null, { status: 401 });
	return async (request) => {
		const input = parseSignatureInput(request.headers.get("signature-input"));
		if (!input || input.params.keyid !== receiver.keyid) return refuse();
		if (!required.every((name) => input.components.includes(name))) return refuse();
		const { created, nonce } = input.params;
		if (typeof created !== "number" || typeof nonce !== "string") return refuse();
		const age = Math.floor(receiver.now() / 1000) - created;
		if (age < 0 || age > maxAgeSeconds) return refuse();
		const id = `${receiver.keyid}:${nonce}`;
		if (receiver.seen.has(id)) return refuse();
		const signature = parseSignature(request.headers.get("signature"), input.label);
		const base = signatureBase(request, input);
		if (!signature || base === undefined) return refuse();
		const mac = Buffer.from(await crypto.subtle.sign("HMAC", receiver.key, new TextEncoder().encode(base)));
		if (signature.length !== mac.length || !crypto.timingSafeEqual(mac, signature)) return refuse();
		const body = await request.text();
		if (request.headers.get("content-digest") !== contentDigest(body)) return refuse();
		receiver.seen.add(id);
		try {
			receiver.onEvent(JSON.parse(body) as Json);
		} catch {
			return new Response(null, { status: 400 });
		}
		return new Response(null, { status: 202 });
	};
}
