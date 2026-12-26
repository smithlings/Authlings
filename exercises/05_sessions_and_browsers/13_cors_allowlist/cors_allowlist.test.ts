import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser, type Page } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApi } from "./cors_allowlist.ts";

export const shipped_failure = "must not read the response";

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

test("a page on another site must not read the response", async () => {
	const browser = await victim();
	await assert.rejects(
		read(browser.pageAt("https://attacker.invalid/")),
		TypeError,
		"a page on attacker.invalid must not read the response: allow only listed origins (Fetch section 3.3.5)",
	);
});

test("a partner site reads the profile", async () => {
	const browser = await victim();
	assert.match(await read(browser.pageAt("https://partner.example.org/")), /alice@example\.org/);
});

test("answers vary by Origin, for allowed and refused origins alike", async () => {
	const browser = await victim();
	await browser.pageAt("https://partner.example.org/").fetch(`${api}/profile`, { credentials: "include" });
	await browser
		.pageAt("https://attacker.invalid/")
		.fetch(`${api}/profile`, { credentials: "include" })
		.catch(() => undefined);
	for (const sent of browser.history.filter((entry) => entry.kind === "fetch")) {
		assert.equal(
			sent.responseHeaders.get("vary"),
			"origin",
			"a response that depends on Origin must say Vary: Origin so a cache does not hand it to another site (Fetch, CORS protocol and HTTP caches)",
		);
	}
});
