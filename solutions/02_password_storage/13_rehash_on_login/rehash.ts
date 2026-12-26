// Hardware gets faster, so a cost that was right at registration is too low
// years later, and the hash cannot be raised without the password. Login is
// the one moment the password is in hand. NIST SP 800-63B-4 expects this: the
// cost factor "SHOULD be increased over time to account for increases in
// computing performance". Verify with the cost stored in the record, never
// the current one, and when the record is below the current cost, hash the
// password again and hand the new record back for the caller to save. Only
// after a correct password, and never to weaken a stronger record.
//
//	hashPassword("letmein2024", { memoryKiB: 64, passes: 1, parallelism: 1 }); // a record at that cost
//
// TODO:
//  1. In login, the record handed back for storing must be hashed again
//     at the current cost; today it is the old record.
import { argon2Sync, randomBytes, timingSafeEqual } from "node:crypto";

export interface Cost {
	readonly memoryKiB: number;
	readonly passes: number;
	readonly parallelism: number;
}

export interface PasswordRecord extends Cost {
	readonly salt: Buffer;
	readonly hash: Buffer;
}

export interface LoginResult {
	readonly ok: boolean;
	/** A record to store in place of the old one. */
	readonly upgraded?: PasswordRecord;
}

function derive(password: string, salt: Buffer, cost: Cost): Buffer {
	return argon2Sync("argon2id", {
		message: password,
		nonce: salt,
		memory: cost.memoryKiB,
		passes: cost.passes,
		parallelism: cost.parallelism,
		tagLength: 32,
	});
}

export function hashPassword(password: string, cost: Cost): PasswordRecord {
	const salt = randomBytes(16);
	return { ...cost, salt, hash: derive(password, salt, cost) };
}

export function needsUpgrade(record: Cost, current: Cost): boolean {
	return record.memoryKiB < current.memoryKiB || record.passes < current.passes || record.parallelism < current.parallelism;
}

export function login(record: PasswordRecord, password: string, current: Cost): LoginResult {
	const ok = timingSafeEqual(derive(password, record.salt, record), record.hash);
	if (!ok) return { ok };
	return needsUpgrade(record, current) ? { ok, upgraded: hashPassword(password, current) } : { ok };
}
