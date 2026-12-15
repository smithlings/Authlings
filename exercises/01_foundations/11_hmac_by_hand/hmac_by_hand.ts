// I AM NOT DONE

// HMAC is two nested hashes of the key and the message, and every JWS HS256
// signature, session cookie and webhook signature uses it. This one is built
// from SHA-256 alone, and it gets every key of 64 bytes or fewer right. SHA-256
// works on 64-byte blocks, so a longer key does not fit in one: HMAC first
// replaces it with its own hash. Truncating it instead makes two long keys that
// share a 64-byte prefix sign alike.
//
// RFC 2104 section 3: "keys longer than B bytes are first hashed using H".
// RFC 2104 section 2: HMAC is "H(K XOR opad, H(K XOR ipad, text))". RFC 4231
// section 4 lists the test cases; 6 and 7 use a 131-byte key.
//
//	new Uint8Array(64).set(sha256(data)); // a 32-byte digest, zero-padded to a block
//
// TODO:
//  1. Hash a key longer than 64 bytes, then pad it with zeros to 64 bytes.
import { createHash } from "node:crypto";

const BLOCK = 64;

function sha256(...parts: Uint8Array[]): Uint8Array {
	const hash = createHash("sha256");
	for (const part of parts) hash.update(part);
	return hash.digest();
}

function xorWith(key: Uint8Array, pad: number): Uint8Array {
	return key.map((byte) => byte ^ pad);
}

export function hmacSha256(key: Uint8Array, message: Uint8Array): Uint8Array {
	const block = new Uint8Array(BLOCK);
	block.set(key.subarray(0, BLOCK));
	const inner = sha256(xorWith(block, 0x36), message);
	return sha256(xorWith(block, 0x5c), inner);
}
