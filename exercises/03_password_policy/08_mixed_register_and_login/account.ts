// I AM NOT DONE

// Register and log in with every rule of this chapter on, over the Argon2id
// PHC record of chapter 02 (NFC first, a salt per user) and the constant-time
// compare of 01_foundations: 15 to 128 code points and no composition rules,
// a whole-password blocklist, a k-anonymity breach check, one answer for
// signup whether or not the email exists, throttling per account and per
// address with a one-hour cap, and the same hash for an unknown email. One
// rule is out of order, and a weak password shows who has an account (CWE-204;
// OWASP Authentication Cheat Sheet: respond with a generic message "regardless
// of whether ... The account does not exist"). Find it in signup.
//
//	await problem("a@example.com", "short") === await problem("b@example.org", "short"); // true
//
// TODO:
//  1. Check the password before looking at whether the email has an account,
//     so a weak password gets the same refusal for every email.
import { argon2Sync, createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const MIN_LENGTH = 15;
export const MAX_LENGTH = 128;
export const MAX_FAILURES = 100;
export const ADDRESS_LIMIT = 20;
export const WINDOW_MS = 15 * 60 * 1000;

export interface Cost {
	readonly memoryKiB: number;
	readonly passes: number;
	readonly parallelism: number;
}

export type Kdf = (password: string, salt: Buffer, cost: Cost) => Buffer;

export const argon2idKdf: Kdf = (password, salt, cost) =>
	argon2Sync("argon2id", {
		message: password,
		nonce: salt,
		memory: cost.memoryKiB,
		passes: cost.passes,
		parallelism: cost.parallelism,
		tagLength: 32,
	});

export interface Mail {
	readonly to: string;
	readonly subject: string;
}

export interface Deps {
	readonly now: () => number;
	readonly kdf: Kdf;
	readonly cost: Cost;
	readonly breachService: (request: Request) => Promise<Response>;
	readonly blocklist: ReadonlySet<string>;
	readonly service: string;
	readonly outbox: Mail[];
}

export interface Accounts {
	signup(email: string, password: string): Promise<Response>;
	login(email: string, password: string, address: string): Promise<Response>;
}

const b64 = (bytes: Buffer): string => bytes.toString("base64").replace(/=+$/, "");

function encode(cost: Cost, salt: Buffer, hash: Buffer): string {
	return `$argon2id$v=19$m=${cost.memoryKiB},t=${cost.passes},p=${cost.parallelism}$${b64(salt)}$${b64(hash)}`;
}

const phc = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]{22})\$([A-Za-z0-9+/]{43})$/;

function parse(record: string): { cost: Cost; salt: Buffer; hash: Buffer } {
	const m = phc.exec(record);
	if (!m) throw new Error("stored record is not an Argon2id PHC string");
	return {
		cost: { memoryKiB: Number(m[1]), passes: Number(m[2]), parallelism: Number(m[3]) },
		salt: Buffer.from(m[4] as string, "base64"),
		hash: Buffer.from(m[5] as string, "base64"),
	};
}

const sha1Hex = (text: string): string => createHash("sha1").update(text, "utf8").digest("hex").toUpperCase();

/** Pwned Passwords range API: only the 5 character prefix is sent, padding is asked for, count 0 rows are dropped. */
async function breachCount(password: string, service: Deps["breachService"]): Promise<number> {
	const hash = sha1Hex(password);
	const request = new Request(new URL(`/range/${hash.slice(0, 5)}`, "https://breach-range.example.org"), {
		headers: { "Add-Padding": "true" },
	});
	const response = await service(request);
	if (!response.ok) throw new Error(`the breach service answered ${response.status}`);
	for (const line of (await response.text()).split("\r\n")) {
		const [suffix, count] = line.split(":");
		if (suffix === hash.slice(5) && Number(count) > 0) return Number(count);
	}
	return 0;
}

/** 30 seconds after the first consecutive failure, doubling, at most an hour. */
function waitMs(failures: number): number {
	return failures === 0 ? 0 : Math.min(30_000 * 2 ** (failures - 1), 3_600_000);
}

const accepted = (): Response => new Response("Check your email to finish signing up", { status: 202 });
const refused = (): Response => new Response("Invalid email or password", { status: 401 });

export function createAccounts(deps: Deps): Accounts {
	const records = new Map<string, string>();
	const failures = new Map<string, { count: number; lastAt: number }>();
	const byAddress = new Map<string, number[]>();
	const dummy = encode(deps.cost, Buffer.alloc(16), Buffer.alloc(32));

	async function problem(email: string, password: string): Promise<string | undefined> {
		const length = [...password.normalize("NFC")].length;
		if (length < MIN_LENGTH) return `the password must have at least ${MIN_LENGTH} characters`;
		if (length > MAX_LENGTH) return `the password must have at most ${MAX_LENGTH} characters`;
		const candidate = password.normalize("NFC").toLowerCase();
		const username = (email.split("@")[0] ?? "").toLowerCase();
		if (deps.blocklist.has(candidate) || candidate === username || candidate === deps.service) {
			return "the password is on the blocklist of common and context-specific passwords";
		}
		if ((await breachCount(password.normalize("NFC"), deps.breachService)) > 0) return "the password appeared in a known breach";
		return undefined;
	}

	function gate(email: string, address: string): Response | undefined {
		const now = deps.now();
		const recent = (byAddress.get(address) ?? []).filter((at) => at > now - WINDOW_MS);
		byAddress.set(address, recent);
		const state = failures.get(email);
		let retryAfterMs = 0;
		if (recent.length >= ADDRESS_LIMIT) retryAfterMs = (recent[0] as number) + WINDOW_MS - now;
		if (state) retryAfterMs = Math.max(retryAfterMs, state.lastAt + waitMs(state.count) - now);
		if (state && state.count >= MAX_FAILURES) return new Response("Too many failed attempts", { status: 429 });
		if (retryAfterMs <= 0) return undefined;
		return new Response("Too many failed attempts", { status: 429, headers: { "Retry-After": String(Math.ceil(retryAfterMs / 1000)) } });
	}

	return {
		async signup(email, password) {
			const existing = records.get(email);
			const reason = existing ? undefined : await problem(email, password);
			if (reason) return new Response(reason, { status: 422 });
			const salt = randomBytes(16);
			const hash = deps.kdf(password.normalize("NFC"), salt, deps.cost);
			if (existing) {
				deps.outbox.push({ to: email, subject: "Someone tried to sign up with your address" });
			} else {
				records.set(email, encode(deps.cost, salt, hash));
				deps.outbox.push({ to: email, subject: "Welcome" });
			}
			return accepted();
		},

		async login(email, password, address) {
			const blocked = gate(email, address);
			if (blocked) return blocked;
			const stored = records.get(email);
			const record = parse(stored ?? dummy);
			const hash = deps.kdf(password.normalize("NFC"), record.salt, record.cost);
			if (timingSafeEqual(hash, record.hash) && stored) {
				failures.delete(email);
				return new Response("Signed in", { status: 200 });
			}
			failures.set(email, { count: (failures.get(email)?.count ?? 0) + 1, lastAt: deps.now() });
			byAddress.set(address, [...(byAddress.get(address) ?? []), deps.now()]);
			return refused();
		},
	};
}
