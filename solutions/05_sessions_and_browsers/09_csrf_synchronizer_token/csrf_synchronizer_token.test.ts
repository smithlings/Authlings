import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApp } from "./csrf_synchronizer_token.ts";

export const shipped_failure = "a transfer with no CSRF token";

const appOrigin = "https://app.example.com";
const blogOrigin = "https://blog.example.com";

async function signedIn(app: ReturnType<typeof createApp>, clock: ReturnType<typeof createClock>, user: string): Promise<Browser> {
	const browser = new Browser({ clock });
	browser.serve(appOrigin, app);
	const home = await browser.open(`${appOrigin}/`);
	await home.submit("/login", { username: user, password: `pw-${user}` });
	return browser;
}

async function formToken(browser: Browser): Promise<string> {
	const page = await browser.open(`${appOrigin}/transfer`);
	const html = (await page.response?.text()) ?? "";
	return /name="csrf" value="([^"]+)"/.exec(html)?.[1] ?? "";
}

async function transfers(browser: Browser): Promise<string> {
	return (await (await browser.open(`${appOrigin}/transfers`)).response?.text()) ?? "";
}

test("a form from the real site carries a token and the transfer goes through", async () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const victim = await signedIn(createApp(), clock, "alice");
	const csrf = await formToken(victim);
	assert.notEqual(csrf, "", "the transfer form includes a csrf field");
	const form = await victim.open(`${appOrigin}/transfer`);
	await form.submit("/transfer", { to: "bob", amount: "5", csrf });
	assert.equal(await transfers(victim), "alice->bob:5");
});

test("a sibling page cannot make a transfer without the token", async () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const victim = await signedIn(createApp(), clock, "alice");
	const blog = victim.pageAt(`${blogOrigin}/posts/1`);
	await blog.submit(`${appOrigin}/transfer`, { to: "mallory", amount: "100" });
	assert.equal(
		await transfers(victim),
		"",
		"a transfer with no CSRF token must be refused: SameSite does not stop a same-site page (OWASP CSRF Prevention Cheat Sheet)",
	);
});

test("a token from the attacker's own session does not work in the victim's", async () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const app = createApp();
	const victim = await signedIn(app, clock, "alice");
	const attacker = await signedIn(app, clock, "mallory");
	const attackersToken = await formToken(attacker);
	const blog = victim.pageAt(`${blogOrigin}/posts/1`);
	await blog.submit(`${appOrigin}/transfer`, { to: "mallory", amount: "100", csrf: attackersToken });
	assert.equal(
		await transfers(victim),
		"",
		"a token must be bound to the session it was issued for, or the attacker fetches one from their own session (OWASP CSRF Prevention Cheat Sheet)",
	);
});
