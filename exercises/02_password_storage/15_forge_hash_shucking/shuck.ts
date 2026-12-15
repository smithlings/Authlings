// I AM NOT DONE

// A wrapped record, argon2id(md5(password)), has an unexpected weakness: its
// input is an MD5 that may already sit in another site's breach. Hash each
// leaked MD5 with this record's salt and compare, and one Argon2id per leaked
// hash tells you whether it is inside, with no password guessed. Then the MD5
// falls to a fast wordlist attack. This is password shucking (Sam Croley,
// "What the Shuck?", DEF CON 2020). OWASP Password Storage Cheat Sheet: it
// "is easy to check if bcrypt(base64(H($password))), $salt, $cost) ==
// bcrypt(base64($leaked_hash), $salt, $cost)". Exercise 16 closes it.
//
// Here you are the attacker. Try each leaked MD5 as the input:
//
//	timingSafeEqual(derive(leakedMd5, record.salt), record.hash)
//
// TODO:
//  1. Make shuck try every leaked MD5 and return the one inside the record,
//     or undefined if none is.
import { argon2Sync, timingSafeEqual } from "node:crypto";

export interface WrappedRecord {
	readonly salt: Buffer;
	readonly hash: Buffer;
}

export type Derive = (md5Hex: string, salt: Buffer) => Buffer;

/** What the site does: argon2id over the hex MD5 of the password. */
export const derive: Derive = (md5Hex, salt) =>
	argon2Sync("argon2id", { message: md5Hex, nonce: salt, memory: 64, passes: 1, parallelism: 1, tagLength: 32 });

export function shuck(record: WrappedRecord, leakedMd5: readonly string[], deriveHash: Derive): string | undefined {
	const first = leakedMd5[0];
	if (first !== undefined && timingSafeEqual(deriveHash(first, record.salt), record.hash)) return first;
	return undefined;
}
