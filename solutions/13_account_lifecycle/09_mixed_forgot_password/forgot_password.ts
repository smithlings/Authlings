// A forgot-password flow joins several rules from this chapter and from
// earlier ones, and two of them are missing here.
// Chapter 03: a different answer for an unknown address lists the accounts
// (CWE-204). OWASP Forgot Password Cheat Sheet: "Return a consistent message
// for both existent and non-existent accounts." NIST SP 800-63B-4 section
// 3.1.1.2: passwords used as a single factor must be "a minimum of 15
// characters in length".
//
//	if (account === undefined) return sameAnswer(); // the reply never depends on the account
//
// TODO:
//  1. Answer /forgot the same way, with the same status and body, when the
//     address has no account.
//  2. Refuse a new password of fewer than 15 code points in /reset and keep
//     the token usable.
import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

export type Handler = (request: Request) => Promise<Response>;

export interface Mail {
	to: string;
	link: string;
}

export interface Deps {
	origin: string;
	now: () => number;
	outbox: Mail[];
}

export interface App {
	handler: Handler;
	register(email: string, password: string): void;
}

interface Account {
	email: string;
	salt: Buffer;
	hash: Buffer;
}

const lifetimeMs = 20 * 60 * 1000;

function digest(token: string): string {
	return createHash("sha256").update(token).digest("hex");
}

function hashPassword(password: string, salt: Buffer): Buffer {
	return scryptSync(password.normalize("NFC"), salt, 32);
}

export function createApp(deps: Deps): App {
	// Keys are upper-cased addresses; each value keeps the address as registered.
	const accounts = new Map<string, Account>();
	const resets = new Map<string, { account: Account; expiresAt: number }>();

	function setPassword(account: Account, password: string): void {
		account.salt = randomBytes(16);
		account.hash = hashPassword(password, account.salt);
	}

	const handler: Handler = async (request) => {
		const url = new URL(request.url);
		if (request.method !== "POST") return new Response("not found", { status: 404 });
		const form = new URLSearchParams(await request.text());

		if (url.pathname === "/forgot") {
			const typed = form.getAll("email");
			if (typed.length !== 1) return new Response("bad request", { status: 400 });
			const account = accounts.get((typed[0] ?? "").toUpperCase());
			if (account !== undefined) {
				const token = randomBytes(32).toString("base64url");
				resets.set(digest(token), { account, expiresAt: deps.now() + lifetimeMs });
				deps.outbox.push({ to: account.email, link: `${deps.origin}/reset?token=${token}` });
			}
			return new Response("If the address has an account, a mail is on its way.", { status: 202 });
		}

		if (url.pathname === "/reset") {
			const key = digest(form.get("token") ?? "");
			const record = resets.get(key);
			if (record === undefined || deps.now() >= record.expiresAt) return new Response("invalid token", { status: 400 });
			const password = form.get("password") ?? "";
			if ([...password].length < 15) return new Response("password too short", { status: 400 });
			resets.delete(key);
			setPassword(record.account, password);
			return new Response(null, { status: 204 });
		}

		if (url.pathname === "/login") {
			const account = accounts.get((form.get("email") ?? "").toUpperCase());
			const candidate = hashPassword(form.get("password") ?? "", account?.salt ?? randomBytes(16));
			const ok = account !== undefined && timingSafeEqual(account.hash, candidate);
			return new Response(ok ? "signed in" : "denied", { status: ok ? 200 : 401 });
		}

		return new Response("not found", { status: 404 });
	};

	return {
		handler,
		register(email, password) {
			const account: Account = { email, salt: Buffer.alloc(0), hash: Buffer.alloc(0) };
			setPassword(account, password);
			accounts.set(email.toUpperCase(), account);
		},
	};
}
