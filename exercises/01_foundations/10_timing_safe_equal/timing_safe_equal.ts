// I AM NOT DONE

// === and Buffer.equals stop at the first byte that differs, so the answer
// arrives sooner the fewer leading bytes are right (the last exercise showed
// the attack; CVE-2009-3875 was Java's MessageDigest.isEqual doing it).
// crypto.timingSafeEqual looks at every byte, but it throws when the two
// buffers differ in length, and a throw is a second answer an attacker can
// tell apart. digest() hashes a token first: two digests have the same length.
//
// RFC 7518 section 3.2: the HMAC comparison "MUST be done in a constant-time
// manner to thwart timing attacks."
//
//	crypto.timingSafeEqual(Buffer.from("ab"), Buffer.from("ab")); // true; throws on unequal lengths
//
// TODO:
//  1. Compare the two digests with crypto.timingSafeEqual instead of
//     Buffer.equals.
import crypto from "node:crypto";

function digest(value: string): Buffer {
	return crypto.createHash("sha256").update(value).digest();
}

// Does the token a client presented equal the one the server stored?
export function tokensMatch(presented: string, stored: string): boolean {
	return digest(presented).equals(digest(stored));
}
