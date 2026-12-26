// Every hash reads its whole input, and some read it many times: Django's
// PBKDF2 took about a minute on a 1 MB password, so a few requests could pin
// a server's CPU (CVE-2013-1443). Refuse an absurd password before the slow
// hash runs, and refuse it whole: cutting it short would accept every
// password that shares the first bytes. Django's fix was to "fail
// authentication for any password exceeding 4096 bytes". NIST SP 800-63B-4
// section 3.1.1.2 sets the floor for any limit ("SHOULD permit a maximum
// password length of at least 64 characters") and forbids the shortcut:
// verify "the entire submitted password (e.g., not truncate it)".
//
//	Buffer.byteLength("\u{1F511}", "utf8")  // 4: a byte limit counts UTF-8
//
// TODO:
//  1. In verifyPassword, return false for a password longer than
//     MAX_PASSWORD_BYTES UTF-8 bytes, before slowHash runs.
import { timingSafeEqual } from "node:crypto";

export const MAX_PASSWORD_BYTES = 4096;

export type SlowHash = (password: string, salt: Buffer) => Buffer;

export interface PasswordRecord {
	readonly salt: Buffer;
	readonly hash: Buffer;
}

export function verifyPassword(record: PasswordRecord, password: string, slowHash: SlowHash): boolean {
	if (Buffer.byteLength(password, "utf8") > MAX_PASSWORD_BYTES) return false;
	return timingSafeEqual(slowHash(password, record.salt), record.hash);
}
