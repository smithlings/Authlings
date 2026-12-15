// I AM NOT DONE

// The same password can reach the server as different code points. An e
// with an acute accent is one code point (U+00E9) from most keyboards, but
// some input methods and copy-paste paths send e plus a combining accent
// (U+0065 U+0301). Both look the same, hash differently, and the user who
// registered on one device is locked out on the other. RFC 8265 section
// 4.2.2, the OpaqueString profile for passwords: "Unicode Normalization Form
// C (NFC) MUST be applied to all strings." NIST SP 800-63B-4 section 3.1.1.2
// applies NFC "before hashing the byte string that represents the
// password". NFC is not case folding; RFC 8265 forbids that for passwords.
//
//	"Am\u00e9lie".normalize("NFD").length  // 7: the accent is its own code point
//
// TODO:
//  1. Make preparePassword return the NFC form, so every hash sees the same
//     code points.
import { pbkdf2Sync, randomBytes, timingSafeEqual } from "node:crypto";

export interface PasswordRecord {
	readonly salt: Buffer;
	readonly hash: Buffer;
}

export function preparePassword(password: string): string {
	return password;
}

// 1,000 iterations keeps the tests fast; exercise 06 sets the real count.
function derive(password: string, salt: Buffer): Buffer {
	return pbkdf2Sync(preparePassword(password), salt, 1_000, 32, "sha256");
}

export function hashPassword(password: string): PasswordRecord {
	const salt = randomBytes(16);
	return { salt, hash: derive(password, salt) };
}

export function verifyPassword(record: PasswordRecord, password: string): boolean {
	return timingSafeEqual(derive(password, record.salt), record.hash);
}
