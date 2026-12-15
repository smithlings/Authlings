import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { test } from "node:test";
import { argon2idKdf, bcryptModel, type Config, type Kdf, login, migrate, type Peppers, type Row, register } from "./store.ts";

export const shipped_failure = "an unknown user must cost one hash";

const k1 = randomBytes(32);
const k2 = randomBytes(32);
const cost = { memoryKiB: 64, passes: 1, parallelism: 1 };

function setup(
	peppers: Peppers = { current: "k1", keys: new Map([["k1", k1]]) },
	at = cost,
): { config: Config; calls: () => number; reset: () => void } {
	let calls = 0;
	const kdf: Kdf = (...args) => {
		calls++;
		return argon2idKdf(...args);
	};
	return { config: { cost: at, peppers, kdf }, calls: () => calls, reset: () => (calls = 0) };
}

const md5Hex = (text: string): string => createHash("md5").update(text, "utf8").digest("hex");

test("a registered user logs in with the right password only", () => {
	const { config } = setup();
	const db = new Map<string, Row>();
	assert.equal(register(db, "amara@example.com", "correct horse battery staple", config), true);
	assert.equal(register(db, "amara@example.com", "another passphrase", config), false, "a name is registered once");
	assert.equal(login(db, "amara@example.com", "correct horse battery staple", config), true);
	assert.equal(login(db, "amara@example.com", "correct horse battery stapler", config), false);
});

test("the row is one PHC string with the key id and no padding", () => {
	const { config } = setup();
	const db = new Map<string, Row>();
	register(db, "amara@example.com", "letmein2024", config);
	const phc = db.get("amara@example.com")?.phc ?? "";
	assert.match(phc, /^\$argon2id\$v=19\$m=64,t=1,p=1,keyid=[A-Za-z0-9+/]+\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/);
});

test("the same password gives different rows", () => {
	const { config } = setup();
	const db = new Map<string, Row>();
	register(db, "amara@example.com", "letmein2024", config);
	register(db, "chen@example.com", "letmein2024", config);
	assert.notEqual(db.get("amara@example.com")?.phc, db.get("chen@example.com")?.phc);
});

test("a password typed with a combining accent logs in", () => {
	const { config } = setup();
	const db = new Map<string, Row>();
	register(db, "amara@example.com", "un caf\u00e9 au lait sur la terrasse", config);
	assert.equal(
		login(db, "amara@example.com", "un cafe\u0301 au lait sur la terrasse", config),
		true,
		"NFC before hashing (RFC 8265 section 4.2.2)",
	);
});

test("a huge password is refused before any hash runs", () => {
	const { config, calls, reset } = setup();
	const db = new Map<string, Row>();
	register(db, "amara@example.com", "letmein2024", config);
	reset();
	assert.equal(register(db, "chen@example.com", "A".repeat(1024 * 1024), config), false);
	assert.equal(login(db, "amara@example.com", "A".repeat(1024 * 1024), config), false);
	assert.equal(calls(), 0, "a password over MAX_PASSWORD_BYTES must be refused before any hash runs (CVE-2013-1443)");
});

test("an unknown user costs one hash, like a known one", () => {
	const { config, calls, reset } = setup();
	const db = new Map<string, Row>();
	register(db, "amara@example.com", "letmein2024", config);
	reset();
	login(db, "amara@example.com", "letmein2025", config);
	const known = calls();
	reset();
	assert.equal(login(db, "nobody@example.com", "letmein2025", config), false);
	assert.equal(known, 1);
	assert.equal(
		calls(),
		1,
		"an unknown user must cost one hash like a known one, or the response time lists the accounts (OWASP Authentication Cheat Sheet)",
	);
});

test("a rotated pepper and a raised cost upgrade the row at login", () => {
	const old = setup();
	const db = new Map<string, Row>();
	register(db, "amara@example.com", "letmein2024", old.config);
	const before = db.get("amara@example.com")?.phc;
	const now = setup(
		{
			current: "k2",
			keys: new Map([
				["k1", k1],
				["k2", k2],
			]),
		},
		{ memoryKiB: 128, passes: 2, parallelism: 1 },
	);
	assert.equal(login(db, "amara@example.com", "letmein2025", now.config), false);
	assert.equal(db.get("amara@example.com")?.phc, before, "a wrong password changes nothing");
	assert.equal(login(db, "amara@example.com", "letmein2024", now.config), true, "the old key still verifies the old record");
	assert.match(db.get("amara@example.com")?.phc ?? "", /m=128,t=2,p=1,keyid=/);
	assert.notEqual(db.get("amara@example.com")?.phc, before);
	const retired = setup({ current: "k2", keys: new Map([["k2", k2]]) }, now.config.cost);
	assert.equal(login(db, "amara@example.com", "letmein2024", retired.config), true, "the upgraded row no longer needs k1");
});

test("a row whose key was retired is refused", () => {
	const old = setup();
	const db = new Map<string, Row>();
	register(db, "amara@example.com", "letmein2024", old.config);
	const retired = setup({ current: "k2", keys: new Map([["k2", k2]]) });
	assert.equal(login(db, "amara@example.com", "letmein2024", retired.config), false);
});

test("legacy MD5 and bcrypt-model rows are wrapped, then replaced at login", () => {
	const { config } = setup();
	const db = new Map<string, Row>();
	const salt = Buffer.from("0123456789abcdef");
	migrate(
		db,
		[
			{ username: "amara@example.com", md5: md5Hex("letmein2024") },
			{ username: "chen@example.com", bcryptModel: { salt, hash: bcryptModel(salt, "correct horse battery staple") } },
		],
		config,
	);
	assert.equal(JSON.stringify([...db]).includes(md5Hex("letmein2024")), false, "no fast hash stays in the database");
	assert.equal(db.get("amara@example.com")?.legacy?.kind, "md5");
	assert.equal(login(db, "amara@example.com", "letmein2025", config), false);
	assert.equal(login(db, "amara@example.com", "letmein2024", config), true);
	assert.equal(db.get("amara@example.com")?.legacy, undefined, "the next login replaces the wrapped row with a direct one");
	assert.equal(login(db, "amara@example.com", "letmein2024", config), true);
	assert.equal(login(db, "chen@example.com", "correct horse battery staple", config), true);
	assert.equal(db.get("chen@example.com")?.legacy, undefined);
	assert.equal(login(db, "chen@example.com", md5Hex("letmein2024"), config), false);
});
