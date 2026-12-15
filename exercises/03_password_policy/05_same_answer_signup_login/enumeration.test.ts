import assert from "node:assert/strict";
import { pbkdf2Sync } from "node:crypto";
import { test } from "node:test";
import { type App, login, signup } from "./enumeration.ts";

export const shipped_failure = "same response";

function makeApp(): { app: App; hashes: () => number } {
	let hashes = 0;
	const app: App = {
		accounts: new Map(),
		outbox: [],
		slowHash: (password, salt) => {
			hashes++;
			return pbkdf2Sync(password, salt, 1_000, 32, "sha256");
		},
	};
	return { app, hashes: () => hashes };
}

async function snapshot(response: Response): Promise<{ status: number; body: string }> {
	return { status: response.status, body: await response.text() };
}

const owner = "amara@example.com";
const stranger = "chen@example.org";

test("signup gives the same response whether or not the email has an account", async () => {
	const { app } = makeApp();
	await signup(app, owner, "correct horse battery staple");
	const existing = await snapshot(await signup(app, owner, "an attacker's own choice"));
	const fresh = await snapshot(await signup(app, stranger, "another long passphrase"));
	assert.deepEqual(
		existing,
		fresh,
		"signup must give the same response for an existing and a new email (OWASP Authentication Cheat Sheet)",
	);
});

test("signup does the same hashing work in both cases", async () => {
	const { app, hashes } = makeApp();
	await signup(app, owner, "correct horse battery staple");
	const before = hashes();
	await signup(app, stranger, "another long passphrase");
	const forNew = hashes() - before;
	await signup(app, owner, "an attacker's own choice");
	const forExisting = hashes() - before - forNew;
	assert.equal(forNew, 1);
	assert.equal(forExisting, forNew, "an existing email must cost the same hash as a new one, or the response time lists the accounts");
});

test("a signup for an existing email does not change that account", async () => {
	const { app } = makeApp();
	await signup(app, owner, "correct horse battery staple");
	await signup(app, owner, "an attacker's own choice");
	assert.equal((await login(app, owner, "correct horse battery staple")).status, 200);
	assert.equal((await login(app, owner, "an attacker's own choice")).status, 401, "signup must never overwrite an existing password");
});

test("the existing owner is told by email, a new user is welcomed", async () => {
	const { app } = makeApp();
	await signup(app, stranger, "another long passphrase");
	assert.deepEqual(app.outbox, [{ to: stranger, subject: "Welcome" }]);
	app.outbox.length = 0;
	await signup(app, stranger, "an attacker's own choice");
	assert.equal(app.outbox.length, 1);
	assert.equal(app.outbox[0]?.to, stranger, "the notice goes to the address on the account, not to the requester");
	assert.notEqual(app.outbox[0]?.subject, "Welcome");
});

test("login answers the same for a wrong password and an unknown email, at the same cost", async () => {
	const { app, hashes } = makeApp();
	await signup(app, owner, "correct horse battery staple");
	const before = hashes();
	const wrong = await snapshot(await login(app, owner, "letmein2024"));
	const known = hashes() - before;
	const unknown = await snapshot(await login(app, "nobody@example.com", "letmein2024"));
	assert.deepEqual(wrong, unknown, "login must give one answer for a wrong password and an unknown account");
	assert.equal(hashes() - before - known, known, "an unknown account must cost one hash like a known one");
	assert.equal(wrong.status, 401);
});
