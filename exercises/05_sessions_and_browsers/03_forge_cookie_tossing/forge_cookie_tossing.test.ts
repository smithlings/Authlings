import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApp, tossingCookie } from "./forge_cookie_tossing.ts";

export const shipped_failure = "the victim must end up in the attacker's session";

const appOrigin = "https://app.example.com";
const blogOrigin = "https://blog.example.com";

async function signIn(browser: Browser, username: string, password: string): Promise<void> {
	const page = await browser.open(`${appOrigin}/`);
	await page.submit("/login", { username, password });
}

async function sessionOf(browser: Browser): Promise<string> {
	const cookie = browser.jar.list().find((entry) => entry.name === "session" && entry.domain === "app.example.com");
	assert.ok(cookie !== undefined, "a login sets the session cookie");
	return cookie.value;
}

test("the blog plants the attacker's session in a victim who is already logged in", async () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const app = createApp();
	const attacker = new Browser({ clock });
	attacker.serve(appOrigin, app);
	await signIn(attacker, "mallory", "pw-mallory");
	const attackerId = await sessionOf(attacker);

	const victim = new Browser({ clock });
	victim.serve(appOrigin, app);
	victim.serve(blogOrigin, async () => new Response("a post", { headers: { "set-cookie": tossingCookie(attackerId) } }));
	await signIn(victim, "alice", "pw-alice");
	await victim.open(`${blogOrigin}/posts/1`);
	const me = await victim.open(`${appOrigin}/me`);
	assert.equal(
		await me.response?.text(),
		"mallory",
		"the victim must end up in the attacker's session: the blog sets a cookie for Domain=example.com with a Path longer than the victim's own (RFC 6265bis sections 8.6 and 5.8.3)",
	);
});
