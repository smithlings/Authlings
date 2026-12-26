import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { ADDRESS_LIMIT, argon2idKdf, createAccounts, type Mail } from "./account.ts";

export const shipped_failure = "same response";

const sha1 = (text: string): string => createHash("sha1").update(text, "utf8").digest("hex").toUpperCase();
const cost = { memoryKiB: 64, passes: 1, parallelism: 1 };
const breached = new Map([
	["correct horse battery staple", 5],
	["hunter2hunter2hunter2", 70_000],
]);
const blocklist: ReadonlySet<string> = new Set(["qwertyuiopasdfgh", "1234567890123456", "password"]);
const key = "\u{1F511}";
const stuffer = "203.0.113.7";
const customer = "198.51.100.20";

function setup() {
	const clock = createClock(1_800_000_000_000);
	const outbox: Mail[] = [];
	const paths: string[] = [];
	let hashes = 0;
	const accounts = createAccounts({
		now: clock.now,
		cost,
		kdf: (...args) => {
			hashes++;
			return argon2idKdf(...args);
		},
		blocklist,
		service: "example",
		outbox,
		breachService: async (request) => {
			const url = new URL(request.url);
			paths.push(url.pathname + url.search);
			const prefix = url.pathname.slice("/range/".length);
			const rows = [...breached].filter(([p]) => sha1(p).startsWith(prefix)).map(([p, n]) => `${sha1(p).slice(5)}:${n}`);
			if (request.headers.get("Add-Padding") === "true") rows.push("0000000000000000000000000000000000A:0");
			return new Response(rows.join("\r\n"));
		},
	});
	return { accounts, clock, outbox, paths, hashes: () => hashes };
}

const snap = async (response: Response): Promise<{ status: number; body: string }> => ({
	status: response.status,
	body: await response.text(),
});
const strong = "a long phrase with no capitals or digits";

test("a passphrase with no capital, digit or symbol registers and logs in, accent typed either way", async () => {
	const { accounts } = setup();
	assert.equal((await accounts.signup("amara@example.com", strong)).status, 202);
	assert.equal((await accounts.login("amara@example.com", strong, customer)).status, 200);
	assert.equal((await accounts.login("amara@example.com", "wrong passphrase of some length", customer)).status, 401);
	await accounts.signup("chen@example.org", "un cafe\u0301 au lait sur la terrasse");
	assert.equal(
		(await accounts.login("chen@example.org", "un caf\u00e9 au lait sur la terrasse", customer)).status,
		200,
		"NFC before hashing",
	);
});

test("length is counted in code points: 14 emoji are refused, 15 accepted", async () => {
	const { accounts } = setup();
	assert.equal((await accounts.signup("amara@example.com", key.repeat(14))).status, 422);
	assert.equal((await accounts.signup("amara@example.com", key.repeat(15))).status, 202);
	assert.equal((await accounts.signup("chen@example.org", "short one")).status, 422);
});

test("listed and context passwords are refused with a reason, a passphrase holding a listed word is not", async () => {
	const { accounts } = setup();
	const listed = await accounts.signup("amara@example.com", "QWERTYUIOPASDFGH");
	assert.equal(listed.status, 422);
	assert.match(await listed.text(), /blocklist/);
	assert.equal((await accounts.signup("amaraokaforamara@example.com", "amaraokaforamara")).status, 422);
	assert.equal((await accounts.signup("amara@example.com", "my password is a long odd sentence")).status, 202);
});

test("a breached password is refused and only a 5 character prefix is sent", async () => {
	const { accounts, paths } = setup();
	const response = await accounts.signup("amara@example.com", "hunter2hunter2hunter2");
	assert.equal(response.status, 422);
	assert.match(await response.text(), /breach/);
	await accounts.signup("chen@example.org", strong);
	assert.ok(paths.length >= 2);
	for (const path of paths) assert.match(path, /^\/range\/[0-9A-F]{5}$/, "never more than the prefix of the SHA-1 (HIBP API v3)");
});

test("signup answers the same, hashes the same and never overwrites, for an existing email", async () => {
	const { accounts, outbox, hashes } = setup();
	await accounts.signup("amara@example.com", strong);
	const before = hashes();
	const fresh = await snap(await accounts.signup("chen@example.org", "another long passphrase here"));
	const forNew = hashes() - before;
	const existing = await snap(await accounts.signup("amara@example.com", "the attacker's long passphrase"));
	assert.deepEqual(existing, fresh);
	assert.equal(hashes() - before - forNew, forNew, "one hash in both cases");
	assert.equal(outbox.at(-1)?.to, "amara@example.com", "the owner is told by email");
	assert.equal((await accounts.login("amara@example.com", strong, customer)).status, 200);
	assert.equal((await accounts.login("amara@example.com", "the attacker's long passphrase", customer)).status, 401);
});

test("login answers and costs the same for an unknown email", async () => {
	const { accounts, hashes } = setup();
	await accounts.signup("amara@example.com", strong);
	const before = hashes();
	const known = await snap(await accounts.login("amara@example.com", "wrong passphrase of some length", customer));
	const forKnown = hashes() - before;
	const unknown = await snap(await accounts.login("nobody@example.com", "wrong passphrase of some length", customer));
	assert.deepEqual(unknown, known);
	assert.equal(hashes() - before - forKnown, forKnown);
});

test("five wrong guesses make the owner wait, not lock the account, and an unknown email waits alike", async () => {
	const { accounts, clock } = setup();
	await accounts.signup("amara@example.com", strong);
	for (let i = 0; i < 5; i++) {
		await accounts.login("amara@example.com", "wrong passphrase of some length", customer);
		await accounts.login("nobody@example.com", "wrong passphrase of some length", customer);
		if (i < 4) clock.advance(30_000 * 2 ** i);
	}
	const waiting = await accounts.login("amara@example.com", strong, customer);
	assert.equal(waiting.status, 429);
	assert.equal(waiting.headers.get("Retry-After"), "480");
	assert.equal(
		(await accounts.login("nobody@example.com", strong, customer)).headers.get("Retry-After"),
		"480",
		"an unknown email waits the same",
	);
	clock.advance(480_000);
	assert.equal((await accounts.login("amara@example.com", strong, customer)).status, 200);
});

test("one address trying many accounts is stopped, another address is not", async () => {
	const { accounts } = setup();
	await accounts.signup("amara@example.com", strong);
	for (let n = 0; n < ADDRESS_LIMIT; n++)
		assert.equal((await accounts.login(`user${n}@example.com`, "wrong passphrase of some length", stuffer)).status, 401);
	assert.equal((await accounts.login("user99@example.com", "wrong passphrase of some length", stuffer)).status, 429);
	assert.equal((await accounts.login("amara@example.com", strong, customer)).status, 200);
});

test("a weak password gets the same response whether or not the email has an account", async () => {
	const { accounts } = setup();
	await accounts.signup("amara@example.com", strong);
	const existing = await snap(await accounts.signup("amara@example.com", "short"));
	const fresh = await snap(await accounts.signup("chen@example.org", "short"));
	assert.deepEqual(
		existing,
		fresh,
		"signup must give the same response for a weak password whether or not the account exists (OWASP Authentication Cheat Sheet)",
	);
	assert.equal(fresh.status, 422);
	const breachedExisting = await snap(await accounts.signup("amara@example.com", "hunter2hunter2hunter2"));
	assert.equal(breachedExisting.status, 422, "a breached password is refused for an existing account too");
});
