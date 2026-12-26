import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApp } from "./duplicate_cookie_names.ts";

export const shipped_failure = "two cookies named session";

const appOrigin = "https://app.example.com";
const blogOrigin = "https://blog.example.com";

async function signIn(browser: Browser, username: string, password: string): Promise<void> {
	const page = await browser.open(`${appOrigin}/`);
	await page.submit("/login", { username, password });
}

async function victimAfterToss(tossed: (attackerId: string) => string): Promise<Browser> {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const app = createApp();
	const attacker = new Browser({ clock });
	attacker.serve(appOrigin, app);
	await signIn(attacker, "mallory", "pw-mallory");
	const attackerId = attacker.jar.list()[0]?.value ?? "";
	const victim = new Browser({ clock });
	victim.serve(appOrigin, app);
	victim.serve(blogOrigin, async () => new Response("a post", { headers: { "set-cookie": tossed(attackerId) } }));
	await signIn(victim, "alice", "pw-alice");
	await victim.open(`${blogOrigin}/posts/1`);
	return victim;
}

test("one session cookie is read as usual", async () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const victim = new Browser({ clock });
	victim.serve(appOrigin, createApp());
	await signIn(victim, "alice", "pw-alice");
	const me = await victim.open(`${appOrigin}/me`);
	assert.equal(await me.response?.text(), "alice");
});

test("two cookies named session are refused when the sibling's sorts first", async () => {
	const victim = await victimAfterToss((id) => `session=${id}; Domain=example.com; Path=/me`);
	const me = await victim.open(`${appOrigin}/me`);
	assert.equal(
		me.response?.status,
		401,
		"two cookies named session must be refused: the server must not pick one by header order (RFC 6265bis section 4.2.2)",
	);
});

test("two cookies named session are refused when the victim's own sorts first", async () => {
	const victim = await victimAfterToss((id) => `session=${id}; Domain=example.com; Path=/`);
	const me = await victim.open(`${appOrigin}/me`);
	assert.equal(
		me.response?.status,
		401,
		"a server that happens to read the right cookie still guesses; refuse the request (RFC 6265bis section 4.2.2)",
	);
});
