// A signup that says "already registered" tells anyone which emails have an
// account, and a login that answers differently or faster does the same. The
// list feeds credential stuffing and targeted phishing (CWE-204). OWASP
// Authentication Cheat Sheet: "an application must respond with a generic
// error message regardless of whether: The user ID or password was incorrect.
// The account does not exist", and "The account registration feature should
// also be taken into consideration". Say the same thing in both cases, do
// the same hashing, and tell the real owner by email.
//
//	app.outbox.push({ to: email, subject: "Welcome" }); // the shape of a Mail
//
// TODO:
//  1. Answer signup identically whether or not the email has an account.
//  2. Hash once in both cases, and never overwrite the existing password.
//  3. Send the existing owner a notice, and a new user a welcome.
import { pbkdf2Sync, randomBytes, timingSafeEqual } from "node:crypto";

export type SlowHash = (password: string, salt: Buffer) => Buffer;

export interface Account {
	readonly salt: Buffer;
	readonly hash: Buffer;
}

export interface Mail {
	readonly to: string;
	readonly subject: string;
}

export interface App {
	readonly accounts: Map<string, Account>;
	readonly outbox: Mail[];
	readonly slowHash: SlowHash;
}

export const productionHash: SlowHash = (password, salt) => pbkdf2Sync(password, salt, 600_000, 32, "sha256");

const DUMMY: Account = { salt: Buffer.alloc(16), hash: Buffer.alloc(32) };

export async function signup(app: App, email: string, password: string): Promise<Response> {
	const salt = randomBytes(16);
	const hash = app.slowHash(password, salt);
	if (app.accounts.has(email)) {
		app.outbox.push({ to: email, subject: "Someone tried to sign up with your address" });
	} else {
		app.accounts.set(email, { salt, hash });
		app.outbox.push({ to: email, subject: "Welcome" });
	}
	return new Response("Check your email to finish signing up", { status: 202 });
}

export async function login(app: App, email: string, password: string): Promise<Response> {
	const account = app.accounts.get(email) ?? DUMMY;
	const ok = timingSafeEqual(app.slowHash(password, account.salt), account.hash);
	if (!ok || account === DUMMY) return new Response("Invalid email or password", { status: 401 });
	return new Response("Signed in", { status: 200 });
}
