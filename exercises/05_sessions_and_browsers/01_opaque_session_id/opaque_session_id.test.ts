import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApp } from "./opaque_session_id.ts";

export const shipped_failure = "derived from the username";

const origin = "https://app.example.com";

function newBrowser(app = createApp()): Browser {
	const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	browser.serve(origin, app);
	return browser;
}

async function login(browser: Browser, username: string, password: string): Promise<string | undefined> {
	const page = await browser.open(`${origin}/`);
	await page.submit("/login", { username, password });
	return browser.jar.list().find((cookie) => cookie.name === "session")?.value;
}

async function whoami(browser: Browser): Promise<{ status: number; body: string }> {
	const page = await browser.open(`${origin}/me`);
	return { status: page.response?.status ?? 0, body: (await page.response?.text()) ?? "" };
}

test("a session cookie written from a username opens no session", async () => {
	const app = createApp();
	const victim = newBrowser(app);
	await login(victim, "alice", "pw-alice");
	for (const guess of ["alice", Buffer.from("alice").toString("base64url"), Buffer.from("alice").toString("hex")]) {
		const attacker = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
		attacker.serve(origin, app);
		attacker.pageAt(`${origin}/`).setCookie(`session=${guess}`);
		const seen = await whoami(attacker);
		assert.equal(
			seen.status,
			401,
			`the cookie ${guess} must open no session: an ID derived from the username is forgeable (RFC 6265bis section 8.4)`,
		);
	}
});

test("each login gets a fresh ID of at least 16 characters", async () => {
	const app = createApp();
	const first = await login(newBrowser(app), "alice", "pw-alice");
	const second = await login(newBrowser(app), "alice", "pw-alice");
	assert.ok(first !== undefined && second !== undefined, "a login sets the session cookie");
	assert.notEqual(first, second, "two logins of one user must get different IDs (NIST SP 800-63B-4 section 5.1)");
	assert.ok(first.length >= 16, "an ID needs enough random characters for at least 64 bits (NIST SP 800-63B-4 section 5.1)");
});

test("the real login still works", async () => {
	const browser = newBrowser();
	await login(browser, "alice", "pw-alice");
	assert.deepEqual(await whoami(browser), { status: 200, body: "alice" });
	const refused = await login(newBrowser(), "alice", "wrong");
	assert.equal(refused, undefined, "a wrong password gets no session cookie");
});
