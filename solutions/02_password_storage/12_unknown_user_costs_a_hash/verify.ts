// A login that returns at once for an unknown username answers faster than
// one that hashes a wrong password, so response time lists which accounts
// exist, the first step of credential stuffing. The OWASP Authentication
// Cheat Sheet: "the processing time can be significantly different according
// to the case (success vs failure) allowing an attacker to mount a time-based
// attack". The compare is already constant time; the hash is what is missing.
// Check the unknown user against a record nobody can match, do the same work,
// and only then say no.
//
//	Buffer.alloc(32); // 32 zero bytes, a hash no password produces
//
// TODO:
//  1. Define a dummy record that no password matches, hash the submitted
//     password against it for an unknown user, and return false.
import { timingSafeEqual } from "node:crypto";

export type SlowHash = (password: string, salt: Buffer) => Buffer;

export interface PasswordRecord {
	readonly salt: Buffer;
	readonly hash: Buffer;
}

/** A record no password produces: the hash is all zero bytes. */
const DUMMY: PasswordRecord = { salt: Buffer.alloc(16), hash: Buffer.alloc(32) };

export function login(users: ReadonlyMap<string, PasswordRecord>, username: string, password: string, slowHash: SlowHash): boolean {
	const known = users.get(username);
	const record = known ?? DUMMY;
	const matches = timingSafeEqual(slowHash(password, record.salt), record.hash);
	return known !== undefined && matches;
}
