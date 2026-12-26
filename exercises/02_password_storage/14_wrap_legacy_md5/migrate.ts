// I AM NOT DONE

// An old database holds md5(password), and a leak of it is a leak of every
// password in the wordlist. Waiting for users to log in leaves most of it
// exposed for years. OWASP Password Storage Cheat Sheet, Upgrade Method Two:
// "Use the existing password hashes as inputs for a more secure algorithm ...
// These hashes should be replaced with direct hashes of the users' passwords
// next time the user logs in." So migrate hashes the old MD5 with Argon2id
// today, and the first correct login swaps it for argon2id(password). Wrapping
// only helps if the MD5 is gone from the row: copy the fields you mean to keep.
//
//	{ ...row }  // copies every field of row, the md5 as well
//
// TODO:
//  1. Make migrate return a record that no longer holds the MD5 hex.
import { argon2Sync, createHash, randomBytes, timingSafeEqual } from "node:crypto";

export interface LegacyRow {
	readonly username: string;
	readonly md5: string;
}

export interface WrappedRecord {
	readonly username: string;
	readonly kind: "md5-wrapped";
	readonly salt: Buffer;
	readonly hash: Buffer;
}

export interface DirectRecord {
	readonly username: string;
	readonly kind: "argon2id";
	readonly salt: Buffer;
	readonly hash: Buffer;
}

export type StoredRecord = WrappedRecord | DirectRecord;

// Small cost keeps the suite fast; exercise 10 shows how to pick the real one.
function derive(message: string, salt: Buffer): Buffer {
	return argon2Sync("argon2id", { message, nonce: salt, memory: 64, passes: 1, parallelism: 1, tagLength: 32 });
}

export function md5Hex(text: string): string {
	return createHash("md5").update(text, "utf8").digest("hex");
}

export function migrate(row: LegacyRow): WrappedRecord {
	const salt = randomBytes(16);
	return { ...row, kind: "md5-wrapped", salt, hash: derive(row.md5, salt) };
}

export function login(record: StoredRecord, password: string): { ok: boolean; upgraded?: DirectRecord } {
	const message = record.kind === "md5-wrapped" ? md5Hex(password) : password;
	const ok = timingSafeEqual(derive(message, record.salt), record.hash);
	if (!ok || record.kind === "argon2id") return { ok };
	const salt = randomBytes(16);
	return { ok, upgraded: { username: record.username, kind: "argon2id", salt, hash: derive(password, salt) } };
}
