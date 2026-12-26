import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApp } from "./samesite_none.ts";

export const shipped_failure = "a cross-site form post";

const appOrigin = "https://app.example.com";

async function victim(): Promise<Browser> {
	const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	browser.serve(appOrigin, createApp());
	const home = await browser.open(`${appOrigin}/`);
	await home.submit("/login", { username: "alice", password: "pw-alice" });
	return browser;
}

test("a cross-site form post carries no session", async () => {
	const browser = await victim();
	const attacker = browser.pageAt("https://attacker.invalid/");
	await attacker.submit(`${appOrigin}/transfer`, { to: "mallory", amount: "100" });
	const seen = await (await browser.open(`${appOrigin}/transfers`)).response?.text();
	assert.equal(
		seen,
		"",
		"a cross-site form post must not carry the session cookie: SameSite=None makes the cookie ambient authority (RFC 6265bis section 8.2)",
	);
});

test("a link from another site still lands logged in", async () => {
	const browser = await victim();
	const landed = await browser.pageAt("https://attacker.invalid/").navigate(`${appOrigin}/transfers`);
	assert.equal(landed.response?.status, 200, "Lax sends the cookie on a cross-site top-level GET (RFC 6265bis section 4.1.2.7)");
});

test("the cookie does not say None", async () => {
	const browser = await victim();
	const cookie = browser.jar.list().find((entry) => entry.name === "__Host-session");
	assert.equal(cookie?.sameSite, "Lax", "the session cookie is SameSite=Lax (RFC 6265bis section 4.1.2.7)");
});
