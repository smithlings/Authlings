import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { allowRequest, createApp } from "./csrf_fetch_metadata.ts";

export const shipped_failure = "a POST from a sibling subdomain";

const appOrigin = "https://app.example.com";

async function victim(): Promise<Browser> {
	const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	browser.serve(appOrigin, createApp());
	const home = await browser.open(`${appOrigin}/`);
	await home.submit("/login", { username: "alice", password: "pw-alice" });
	return browser;
}

async function transfers(browser: Browser): Promise<string> {
	return (await (await browser.open(`${appOrigin}/transfers`)).response?.text()) ?? "";
}

test("a POST from another site is refused", async () => {
	const browser = await victim();
	await browser.pageAt("https://attacker.invalid/").submit(`${appOrigin}/transfer`, { to: "mallory", amount: "100" });
	assert.equal(await transfers(browser), "", "a cross-site POST must not change state (Fetch Metadata section 2.3)");
});

test("a POST from a sibling subdomain is refused", async () => {
	const browser = await victim();
	await browser.pageAt("https://blog.example.com/posts/1").submit(`${appOrigin}/transfer`, { to: "mallory", amount: "100" });
	assert.equal(
		await transfers(browser),
		"",
		"a POST from a sibling subdomain is same-site, and the session cookie goes with it: allow only same-origin and none (OWASP CSRF Prevention Cheat Sheet)",
	);
});

test("a POST from the app's own page is allowed", async () => {
	const browser = await victim();
	await browser.pageAt(`${appOrigin}/transfer`).submit("/transfer", { to: "bob", amount: "5" });
	assert.equal(await transfers(browser), "alice->bob:5");
});

test("a link from another site still opens the app", async () => {
	const browser = await victim();
	const landed = await browser.pageAt("https://attacker.invalid/").navigate(`${appOrigin}/transfers`);
	assert.equal(
		landed.response?.status,
		200,
		"a cross-site GET navigation is allowed so that the site can be linked (OWASP CSRF Prevention Cheat Sheet)",
	);
});

test("an unsafe request with no Sec-Fetch-Site header is refused", () => {
	const bare = new Request(`${appOrigin}/transfer`, { method: "POST" });
	assert.equal(
		allowRequest(bare),
		false,
		"a client that sends no label cannot be told from an attacker: fail safe on unsafe methods (OWASP CSRF Prevention Cheat Sheet)",
	);
});
