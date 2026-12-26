// I AM NOT DONE

// Recovery codes are the way back in when the phone is lost, so they are
// worth as much as the password. A printed code that still works after use can
// be read off a discarded sheet, a screenshot or a backup and used again.
// NIST SP 800-63B-4 section 3.1.2.2: "A secret from a look-up secret authenticator
// SHALL be used successfully only once." and "All look-up secrets SHALL be stored
// in a hashed form using an approved hashing function."
//
//	const wasPresent = store.delete(hash);   // true when the entry existed, false otherwise
//
// TODO:
//  1. Make redeem take the code out of the store when it matches, so it works once.
import { createHash, randomBytes } from "node:crypto";

/** 128 random bits per code, above the 64 bits NIST SP 800-63B-4 section 4.2.1.1 asks of a recovery code. */
export function issueRecoveryCodes(count = 10): { codes: string[]; store: Set<string> } {
	const codes = Array.from({ length: count }, () => randomBytes(16).toString("base64url"));
	return { codes, store: new Set(codes.map(hashCode)) };
}

// The codes are random with 128 bits, so a fast hash is enough (no salt or stretching needed).
function hashCode(code: string): string {
	return createHash("sha256").update(code).digest("hex");
}

export function redeem(store: Set<string>, code: string): boolean {
	return store.has(hashCode(code));
}
