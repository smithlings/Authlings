// Peppers get replaced: a key is suspected, or policy says every year. OWASP
// says a changed pepper "will require forcing all users whose passwords were
// protected by the previous pepper to reset their passwords", and that is
// true when you throw the old key away. Keep old keys, and name the key in
// each record (the PHC `keyid` parameter exists "to allow the application to
// locate the key to use", C2SP phc-strings), and no one resets anything: a
// record verifies under its own key, and at login, when the password is in
// hand, it is hashed again under the current one. A key no record names can be
// retired, and a record whose key is gone is refused, never tried with another.
//
//	new Map([["k1", key]]).get("k0"); // undefined for an id the map lacks
//
// TODO:
//  1. In login, verify with the key the record names, and refuse a record whose
//     key id is unknown.
import { argon2Sync, randomBytes, timingSafeEqual } from "node:crypto";

export interface Peppers {
	/** The id new records are made with. */
	readonly current: string;
	readonly keys: ReadonlyMap<string, Buffer>;
}

export interface PasswordRecord {
	readonly keyid: string;
	readonly salt: Buffer;
	readonly hash: Buffer;
}

export interface LoginResult {
	readonly ok: boolean;
	readonly upgraded?: PasswordRecord;
}

function derive(password: string, salt: Buffer, secret: Buffer): Buffer {
	return argon2Sync("argon2id", { message: password, nonce: salt, memory: 64, passes: 1, parallelism: 1, tagLength: 32, secret });
}

function currentKey(peppers: Peppers): Buffer {
	const key = peppers.keys.get(peppers.current);
	if (!key) throw new RangeError(`no key for the current pepper id ${peppers.current}`);
	return key;
}

export function hashPassword(password: string, peppers: Peppers): PasswordRecord {
	const salt = randomBytes(16);
	return { keyid: peppers.current, salt, hash: derive(password, salt, currentKey(peppers)) };
}

/** Key ids in `peppers` that no record names: safe to retire. */
export function unusedKeys(records: readonly PasswordRecord[], peppers: Peppers): string[] {
	const used = new Set(records.map((record) => record.keyid));
	return [...peppers.keys.keys()].filter((id) => !used.has(id) && id !== peppers.current);
}

export function login(record: PasswordRecord, password: string, peppers: Peppers): LoginResult {
	const key = peppers.keys.get(record.keyid);
	if (!key) return { ok: false };
	const ok = timingSafeEqual(derive(password, record.salt, key), record.hash);
	if (!ok) return { ok };
	return record.keyid === peppers.current ? { ok } : { ok, upgraded: hashPassword(password, peppers) };
}
