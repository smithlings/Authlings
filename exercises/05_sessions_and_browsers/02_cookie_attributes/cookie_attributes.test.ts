import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApp } from "./cookie_attributes.ts";

export const shipped_failure = "document.cookie must not contain the session ID";

const secure = "https://app.example.com";
const plain = "http://app.example.com";

async function loggedIn(): Promise<Browser> {
	const app = createApp();
	const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	browser.serve(secure, app);
	browser.serve(plain, app);
	const page = await browser.open(`${secure}/`);
	await page.submit("/login", { username: "alice", password: "pw-alice" });
	return browser;
}

test("a script on the page cannot read the session cookie", async () => {
	const browser = await loggedIn();
	const xss = browser.pageAt(`${secure}/`);
	assert.doesNotMatch(
		xss.cookie,
		/session=/,
		"document.cookie must not contain the session ID, so XSS cannot send it away: set HttpOnly (RFC 6265bis section 4.1.2.6)",
	);
});

test("the session cookie is not sent over plain HTTP", async () => {
	const browser = await loggedIn();
	const page = await browser.open(`${plain}/me`);
	assert.equal(
		page.response?.status,
		401,
		"a request over http must not carry the session cookie: set Secure (NIST SP 800-63B-4 section 5.1.1)",
	);
});

test("the session cookie states its SameSite value", async () => {
	const browser = await loggedIn();
	const cookie = browser.jar.list().find((entry) => entry.name === "session");
	assert.ok(cookie !== undefined, "login sets a session cookie");
	assert.ok(
		cookie.sameSite === "Lax" || cookie.sameSite === "Strict",
		`SameSite must be Lax or Strict on purpose, got ${cookie.sameSite} (RFC 6265bis section 4.1.2.7)`,
	);
});

test("the real user still reaches the page", async () => {
	const browser = await loggedIn();
	const page = await browser.open(`${secure}/me`);
	assert.equal(await page.response?.text(), "alice");
});
