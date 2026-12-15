import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { type App, createApp, type Mail } from "./forgot_password.ts";

export const shipped_failure = "the same response for unknown addresses";

const origin = "https://app.example.com";
const email = "chidi@example.com";
const oldPassword = "the old passphrase 1";
const newPassword = "a new passphrase 2";

function form(path: string, fields: [string, string][], base: string = origin): Request {
	return new Request(`${base}${path}`, {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded" },
		body: new URLSearchParams(fields),
	});
}

function setup(): { app: App; outbox: Mail[]; advance: (ms: number) => void } {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const outbox: Mail[] = [];
	const app = createApp({ origin, now: clock.now, outbox });
	app.register(email, oldPassword);
	return { app, outbox, advance: (ms) => clock.advance(ms) };
}

async function snapshot(response: Response): Promise<{ status: number; body: string }> {
	return { status: response.status, body: await response.text() };
}

function tokenOf(mail: Mail | undefined): string {
	return new URL(mail?.link ?? "https://missing.invalid").searchParams.get("token") ?? "";
}

test("an unknown address gets the same response as a known one", async () => {
	const { app, outbox } = setup();
	const known = await snapshot(await app.handler(form("/forgot", [["email", email]])));
	const unknown = await snapshot(await app.handler(form("/forgot", [["email", "stranger@example.org"]])));
	assert.deepEqual(
		unknown,
		known,
		"the same response for unknown addresses: the reply must not list accounts (OWASP Forgot Password Cheat Sheet)",
	);
	assert.equal(outbox.length, 1, "only the known address gets a mail");
});

test("the link points at the configured origin even when the request names another host", async () => {
	const { app, outbox } = setup();
	await app.handler(form("/forgot", [["email", email]], "https://attacker.invalid"));
	assert.equal(new URL(outbox[0]?.link ?? "https://missing.invalid").origin, origin);
});

test("two email values are refused and nothing is mailed", async () => {
	const { app, outbox } = setup();
	const response = await app.handler(
		form("/forgot", [
			["email", email],
			["email", "mallory@attacker.invalid"],
		]),
	);
	assert.equal(response.status, 400);
	assert.equal(outbox.length, 0);
});

test("a dotless i collision mails the stored address", async () => {
	const { app, outbox } = setup();
	await app.handler(form("/forgot", [["email", "ch\u0131di@example.com"]]));
	assert.deepEqual(
		outbox.map((mail) => mail.to),
		[email],
	);
});

test("a new password of 14 code points is refused and the token still works", async () => {
	const { app, outbox } = setup();
	await app.handler(form("/forgot", [["email", email]]));
	const token = tokenOf(outbox[0]);
	const short = await app.handler(
		form("/reset", [
			["token", token],
			["password", "fourteen chars"],
		]),
	);
	assert.equal(short.status, 400, "a single-factor password needs at least 15 characters (NIST SP 800-63B-4 section 3.1.1.2)");
	const long = await app.handler(
		form("/reset", [
			["token", token],
			["password", newPassword],
		]),
	);
	assert.equal(long.status, 204, "a refused password must not use up the token");
});

test("a reset link works once and the new password signs in", async () => {
	const { app, outbox } = setup();
	await app.handler(form("/forgot", [["email", email]]));
	const token = tokenOf(outbox[0]);
	assert.equal(
		(
			await app.handler(
				form("/reset", [
					["token", token],
					["password", newPassword],
				]),
			)
		).status,
		204,
	);
	assert.equal(
		(
			await app.handler(
				form("/reset", [
					["token", token],
					["password", "another passphrase 3"],
				]),
			)
		).status,
		400,
	);
	assert.equal(
		(
			await app.handler(
				form("/login", [
					["email", email],
					["password", newPassword],
				]),
			)
		).status,
		200,
	);
	assert.equal(
		(
			await app.handler(
				form("/login", [
					["email", email],
					["password", oldPassword],
				]),
			)
		).status,
		401,
	);
});

test("a reset link expires", async () => {
	const { app, outbox, advance } = setup();
	await app.handler(form("/forgot", [["email", email]]));
	advance(20 * 60 * 1000);
	const late = await app.handler(
		form("/reset", [
			["token", tokenOf(outbox[0])],
			["password", newPassword],
		]),
	);
	assert.equal(late.status, 400);
});
