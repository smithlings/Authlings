// I AM NOT DONE

// A salt is random bytes stored next to each hash and mixed into it. With a
// salt per record, two users with the same password get different records,
// and a cracker must hash every guess again for every user, so the trick
// from exercise 01 and precomputed (rainbow) tables stop working. One salt
// shared by the whole application only renames the hash function.
// NIST SP 800-63B-4 section 3.1.1.2: "The salt SHALL be at least 32 bits in
// length and chosen to minimize salt value collisions among stored hashes".
// RFC 9106 section 4 says 128 bits "is sufficient for all applications".
//
//	const nonce = randomBytes(16);  // node:crypto, a CSPRNG
//
// TODO:
//  1. Give every record its own 16 random bytes of salt, and drop the
//     application-wide one.
import { pbkdf2Sync, timingSafeEqual } from "node:crypto";

// Low so the tests stay fast. Exercise 06 sets the real count, 600,000.
export const ITERATIONS = 1_000;

const APP_SALT = Buffer.from("example.com/salt");

export interface PasswordRecord {
	readonly salt: Buffer;
	readonly hash: Buffer;
}

export function derive(password: string, salt: Buffer): Buffer {
	return pbkdf2Sync(password, salt, ITERATIONS, 32, "sha256");
}

export function hashPassword(password: string): PasswordRecord {
	const salt = APP_SALT;
	return { salt, hash: derive(password, salt) };
}

export function verifyPassword(record: PasswordRecord, password: string): boolean {
	return timingSafeEqual(derive(password, record.salt), record.hash);
}
