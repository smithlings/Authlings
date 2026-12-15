// sha256(secret + message) looks like a MAC, but a SHA-256 digest is the
// hash's whole internal state. Anyone holding the tag for a message can keep
// hashing from it: they append the padding SHA-256 would have added, then any
// bytes they like, and compute a valid tag for message + padding + suffix
// without the secret. Flickr's API signing worked this way (Duong and
// Rizzo, 2009), and so did many "signed URL" schemes. The server below reads
// a link's parameters with the last one winning, so the suffix can say
// "&user=admin".
//
// FIPS 180-4 section 5.1.1: "Append the bit '1' to the end of the message,
// followed by k zero bits", then "the 64-bit block that is equal to the
// number l" (the message length in bits). The attacker knows the secret's
// length, or tries every length from 1 to 64.
//
//	sha256Resume(digest, processedBytes, suffix); // from sha256.ts
//
// TODO:
//  1. Return a tag that verifies for the extended message, computed from
//     the old tag alone (the message already carries the padding).
import { concat, padding, sha256, sha256Resume } from "./sha256.ts";

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

// The server's tag: sha256(secret + message), in hex.
export function signLink(secret: Uint8Array, message: Uint8Array): string {
	return hex(sha256(concat(secret, message)));
}

export function verifyLink(secret: Uint8Array, message: Uint8Array, tag: string): boolean {
	return signLink(secret, message) === tag;
}

// The query string, split on "&", with the last value of a name winning.
export function parseQuery(message: Uint8Array): Map<string, string> {
	const params = new Map<string, string>();
	for (const pair of Buffer.from(message).toString("latin1").split("&")) {
		const at = pair.indexOf("=");
		if (at > 0) params.set(pair.slice(0, at), pair.slice(at + 1));
	}
	return params;
}

export interface Forgery {
	readonly message: Uint8Array;
	readonly tag: string;
}

export function extend(message: Uint8Array, tag: string, secretLength: number, suffix: string): Forgery {
	const glue = padding(secretLength + message.length);
	const processed = secretLength + message.length + glue.length;
	const resumed = sha256Resume(Buffer.from(tag, "hex"), processed, utf8(suffix));
	return { message: concat(message, glue, utf8(suffix)), tag: hex(resumed) };
}
