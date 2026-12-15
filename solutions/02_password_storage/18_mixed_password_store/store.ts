// A password store you could deploy: Argon2id with a salt per user, a versioned
// pepper, every record one PHC string (exercises 01 to 17), plus the rules
// from 01_foundations: bytes from a CSPRNG and a constant-time compare.
// Register refuses a password over MAX_PASSWORD_BYTES and normalizes to NFC;
// login upgrades old costs, old pepper keys and wrapped legacy MD5 and bcrypt
// rows to a direct record. One rule is missing, and an attacker who times the
// login form can list your accounts (OWASP Authentication Cheat Sheet: "the
// processing time can be significantly different according to the case
// (success vs failure)"). Find it in login.
//
//	config.kdf(message, salt, cost, key);  // the one slow call per attempt
//
// TODO:
//  1. Make a login for an unknown username cost the same single hash as one
//     for a known user, and still return false.
import { argon2Sync, createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const MAX_PASSWORD_BYTES = 4096;

export interface Cost {
	readonly memoryKiB: number;
	readonly passes: number;
	readonly parallelism: number;
}

export interface Peppers {
	readonly current: string;
	readonly keys: ReadonlyMap<string, Buffer>;
}

/** The slow hash, injected so tests can count its calls. */
export type Kdf = (message: string, salt: Buffer, cost: Cost, secret: Buffer) => Buffer;

export interface Config {
	readonly cost: Cost;
	readonly peppers: Peppers;
	readonly kdf: Kdf;
}

export type Legacy = { readonly kind: "md5" } | { readonly kind: "bcrypt-model"; readonly salt: Buffer };

export interface Row {
	readonly phc: string;
	/** Set while the PHC string wraps an old hash instead of the password. */
	readonly legacy?: Legacy;
}

export type LegacyRow =
	| { readonly username: string; readonly md5: string }
	| { readonly username: string; readonly bcryptModel: { readonly salt: Buffer; readonly hash: Buffer } };

export const argon2idKdf: Kdf = (message, salt, cost, secret) =>
	argon2Sync("argon2id", {
		message,
		nonce: salt,
		memory: cost.memoryKiB,
		passes: cost.passes,
		parallelism: cost.parallelism,
		tagLength: 32,
		secret,
	});

// bcryptModel reproduces bcrypt's 72-byte cut only (exercise 07); it is not bcrypt.
export function bcryptModel(salt: Buffer, input: string): Buffer {
	return createHash("sha256").update(salt).update(Buffer.from(input, "utf8").subarray(0, 72)).digest();
}

const b64 = (bytes: Buffer): string => bytes.toString("base64").replace(/=+$/, "");

function encode(cost: Cost, keyid: string, salt: Buffer, hash: Buffer): string {
	return `$argon2id$v=19$m=${cost.memoryKiB},t=${cost.passes},p=${cost.parallelism},keyid=${b64(Buffer.from(keyid))}$${b64(salt)}$${b64(hash)}`;
}

const phc =
	/^\$argon2id\$v=19\$m=(\d{1,10}),t=(\d{1,10}),p=(\d{1,3}),keyid=([A-Za-z0-9+/]{0,11})\$([A-Za-z0-9+/]{22})\$([A-Za-z0-9+/]{43})$/;

function parse(text: string): { cost: Cost; keyid: string; salt: Buffer; hash: Buffer } | undefined {
	const m = phc.exec(text);
	if (!m) return undefined;
	const cost = { memoryKiB: Number(m[1]), passes: Number(m[2]), parallelism: Number(m[3]) };
	return {
		cost,
		keyid: Buffer.from(m[4] as string, "base64").toString("utf8"),
		salt: Buffer.from(m[5] as string, "base64"),
		hash: Buffer.from(m[6] as string, "base64"),
	};
}

function currentKey(peppers: Peppers): Buffer {
	const key = peppers.keys.get(peppers.current);
	if (!key) throw new RangeError(`no key for the current pepper id ${peppers.current}`);
	return key;
}

function tooLong(password: string): boolean {
	return Buffer.byteLength(password, "utf8") > MAX_PASSWORD_BYTES;
}

function direct(password: string, config: Config): Row {
	const salt = randomBytes(16);
	const hash = config.kdf(password.normalize("NFC"), salt, config.cost, currentKey(config.peppers));
	return { phc: encode(config.cost, config.peppers.current, salt, hash) };
}

function wrapped(legacyHash: string, legacy: Legacy, config: Config): Row {
	const salt = randomBytes(16);
	const hash = config.kdf(legacyHash, salt, config.cost, currentKey(config.peppers));
	return { phc: encode(config.cost, config.peppers.current, salt, hash), legacy };
}

export function register(db: Map<string, Row>, username: string, password: string, config: Config): boolean {
	if (db.has(username) || tooLong(password)) return false;
	db.set(username, direct(password, config));
	return true;
}

/** Wrap each old hash in Argon2id now; the first correct login replaces it with a direct record. */
export function migrate(db: Map<string, Row>, rows: readonly LegacyRow[], config: Config): void {
	for (const row of rows) {
		if ("md5" in row) {
			db.set(row.username, wrapped(row.md5, { kind: "md5" }, config));
		} else {
			const { salt, hash } = row.bcryptModel;
			db.set(row.username, wrapped(hash.toString("hex"), { kind: "bcrypt-model", salt }, config));
		}
	}
}

function belowCurrent(cost: Cost, current: Cost): boolean {
	return cost.memoryKiB < current.memoryKiB || cost.passes < current.passes || cost.parallelism < current.parallelism;
}

export function login(db: Map<string, Row>, username: string, password: string, config: Config): boolean {
	if (tooLong(password)) return false;
	const row = db.get(username);
	if (!row) {
		config.kdf(password.normalize("NFC"), Buffer.alloc(16), config.cost, currentKey(config.peppers));
		return false;
	}
	const record = parse(row.phc);
	const key = record && config.peppers.keys.get(record.keyid);
	if (!record || !key) return false;
	let message = password.normalize("NFC");
	if (row.legacy?.kind === "md5") message = createHash("md5").update(password, "utf8").digest("hex");
	if (row.legacy?.kind === "bcrypt-model") message = bcryptModel(row.legacy.salt, password).toString("hex");
	if (!timingSafeEqual(config.kdf(message, record.salt, record.cost, key), record.hash)) return false;
	if (row.legacy || record.keyid !== config.peppers.current || belowCurrent(record.cost, config.cost)) {
		db.set(username, direct(password, config));
	}
	return true;
}
