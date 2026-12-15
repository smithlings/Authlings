// A pepper is a secret key kept outside the database, mixed into every hash.
// A leaked table alone then cannot test a guess, and the shucking of exercise
// 15 stops. NIST SP 800-63B-4: verifiers "SHOULD perform an additional
// iteration of a keyed hashing or encryption operation using a secret key
// known only to the verifier", and "The secret key value SHALL be stored
// separately from the hashed passwords." Argon2 has a place for it: RFC 9106
// section 3.1, the optional "Secret value K", which Node calls `secret`. (PBKDF2 and
// scrypt have none; there the form is an HMAC with the pepper over the hash.)
// The record names its key by id, so the key can change later (exercise 17).
//
//	argon2Sync("argon2id", { message, nonce: salt, associatedData: Buffer.from("example.com"), ... })
//
// TODO:
//  1. Make hashPassword and verifyPassword mix the pepper's key into the hash.
import { argon2Sync, randomBytes, timingSafeEqual } from "node:crypto";

export interface Pepper {
	/** At most 8 bytes, so it fits the PHC `keyid` parameter. */
	readonly id: string;
	readonly key: Buffer;
}

export interface PasswordRecord {
	readonly keyid: string;
	readonly salt: Buffer;
	readonly hash: Buffer;
}

export function derive(message: string, salt: Buffer, secret?: Buffer): Buffer {
	return argon2Sync("argon2id", {
		message,
		nonce: salt,
		memory: 64,
		passes: 1,
		parallelism: 1,
		tagLength: 32,
		...(secret ? { secret } : {}),
	});
}

export function hashPassword(password: string, pepper: Pepper): PasswordRecord {
	const salt = randomBytes(16);
	return { keyid: pepper.id, salt, hash: derive(password, salt, pepper.key) };
}

export function verifyPassword(record: PasswordRecord, password: string, pepper: Pepper): boolean {
	return record.keyid === pepper.id && timingSafeEqual(derive(password, record.salt, pepper.key), record.hash);
}
