import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser, type Page } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApi } from "./cors_suffix_and_null.ts";

export const shipped_failure = "is not a partner origin";

const api = "https://api.example.com";

async function victim(): Promise<Browser> {
	const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	browser.serve(api, createApi());
	const login = await browser.open(`${api}/`);
	await login.submit("/login", { username: "alice" });
	return browser;
}

async function read(page: Page): Promise<string> {
	const response = await page.fetch(`${api}/profile`, { credentials: "include" });
	return response.text();
}

test("a page whose origin only starts with the partner's origin is refused", async () => {
	const browser = await victim();
	const lookalike = browser.pageAt("https://partner.example.org.attacker.invalid/");
	await assert.rejects(
		read(lookalike),
		TypeError,
		"https://partner.example.org.attacker.invalid is not a partner origin: compare whole origins (Fetch section 3.3.3)",
	);
});

test("a sandboxed page with the origin null is refused", async () => {
	const browser = await victim();
	const sandboxed = browser.pageAt("https://partner.example.org/", { sandboxed: true });
	assert.equal(sandboxed.origin, "null");
	await assert.rejects(
		read(sandboxed),
		TypeError,
		"the origin null is not a partner origin: sandboxed frames and redirects send it too (Fetch section 3.3.3)",
	);
});

test("the partner's own origin is still allowed", async () => {
	const browser = await victim();
	assert.match(await read(browser.pageAt("https://partner.example.org/")), /alice@example\.org/);
});
