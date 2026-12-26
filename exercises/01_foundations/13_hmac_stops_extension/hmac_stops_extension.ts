// I AM NOT DONE

// A hash with a secret in front is not a MAC: sha256(secret + message) can be
// extended by anyone who holds a tag (last exercise). HMAC closes that by
// hashing twice with the key mixed in at both ends, so a tag is never a hash
// state the attacker can continue: the outer hash seals the inner one. Use the
// construction from the standard, not a home-made one.
//
// RFC 2104 section 2: HMAC is "H(K XOR opad, H(K XOR ipad, text))". RFC 7518
// section 3.2 requires HMAC SHA-2 for HS256, and the comparison to run in
// constant time.
//
//	createHmac("sha256", secret).update(message).digest("hex");
//
// TODO:
//  1. Sign with HMAC-SHA-256 instead of a hash of secret + message.
import { timingSafeEqual } from "node:crypto";
import { sha256 } from "./sha256.ts";

const concat = (a: Uint8Array, b: Uint8Array): Uint8Array => Uint8Array.from([...a, ...b]);

export function signLink(secret: Uint8Array, message: Uint8Array): string {
	return Buffer.from(sha256(concat(secret, message))).toString("hex");
}

export function verifyLink(secret: Uint8Array, message: Uint8Array, tag: string): boolean {
	const expected = Buffer.from(signLink(secret, message));
	const presented = Buffer.from(tag);
	return presented.length === expected.length && timingSafeEqual(presented, expected);
}
