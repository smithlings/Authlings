// I AM NOT DONE

// PBKDF2 makes one block of hLen bytes at a time, each block with the full
// iteration count (RFC 8018 section 5.2: "T_1 = F (P, S, c, 1) , T_2 = F (P,
// S, c, 2)"). HMAC-SHA-256 gives 32 bytes a block. Ask for 64 and the server
// does the work twice on every login, while an attacker who has the leaked
// hash checks the first block alone and skips the second. Output longer than
// the hash only costs the defender. The OWASP Password Storage Cheat Sheet
// asks for "PBKDF2-HMAC-SHA256: 600,000 iterations" where FIPS-140 rules
// require PBKDF2.
//
//	pbkdf2Sync(password, salt, 600_000, 20, "sha1"); // 20 bytes, one SHA-1 block
//
// TODO:
//  1. Make KEY_LENGTH 32 bytes, one SHA-256 block.
import { pbkdf2Sync } from "node:crypto";

export const ITERATIONS = 600_000;

export const KEY_LENGTH = 64;

/** PBKDF2-HMAC-SHA-256 with any count and length; the RFC 7914 section 11 vector calls it. */
export function pbkdf2(password: string, salt: Buffer, iterations: number, length: number): Buffer {
	return pbkdf2Sync(password, salt, iterations, length, "sha256");
}

export function hashPassword(password: string, salt: Buffer): Buffer {
	return pbkdf2(password, salt, ITERATIONS, KEY_LENGTH);
}
