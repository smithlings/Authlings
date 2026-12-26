import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApp } from "./host_prefix.ts";

export const shipped_failure = "must not reach blog.example.com";

const appOrigin = "https://app.example.com";
const blogOrigin = "https://blog.example.com";

interface World {
	victim: Browser;
	attackerId: string;
}

async function signIn(browser: Browser, username: string, password: string): Promise<void> {
	const page = await browser.open(`${appOrigin}/`);
	await page.submit("/login", { username, password });
}

/** The blog is hostile: whatever Set-Cookie headers `toss` holds, it sends on every page. */
async function world(toss: (attackerId: string) => string[]): Promise<World> {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const app = createApp();
	const attacker = new Browser({ clock });
	attacker.serve(appOrigin, app);
	await signIn(attacker, "mallory", "pw-mallory");
	const attackerId = attacker.jar.list()[0]?.value ?? "";
	const victim = new Browser({ clock });
	victim.serve(appOrigin, app);
	victim.serve(blogOrigin, async () => {
		const headers = new Headers();
		for (const value of toss(attackerId)) headers.append("set-cookie", value);
		return new Response("a post", { headers });
	});
	await signIn(victim, "alice", "pw-alice");
	return { victim, attackerId };
}

test("the session cookie is not sent to a sibling subdomain", async () => {
	const { victim } = await world(() => []);
	await victim.open(`${blogOrigin}/posts/1`);
	assert.equal(
		victim.history.at(-1)?.headers.get("cookie"),
		null,
		"the session cookie must not reach blog.example.com: name it __Host- and drop Domain (RFC 6265bis section 4.1.3.2)",
	);
});

test("a cookie tossed in from the blog opens no session, under either name", async () => {
	const { victim } = await world((id) => [
		`session=${id}; Domain=example.com; Path=/me`,
		`__Host-session=${id}; Domain=example.com; Path=/me`,
		`__Host-session=${id}; Path=/me; Secure`,
	]);
	await victim.open(`${blogOrigin}/posts/1`);
	const me = await victim.open(`${appOrigin}/me`);
	assert.equal(await me.response?.text(), "alice", "the victim must stay in the victim's own session (RFC 6265bis section 4.1.3)");
});

test("the browser keeps the cookie host-only, Secure and on every path", async () => {
	const { victim } = await world(() => []);
	const cookie = victim.jar.list().find((entry) => entry.name.toLowerCase().startsWith("__host-"));
	assert.ok(cookie !== undefined, "the session cookie carries the __Host- prefix (RFC 6265bis section 4.1.3.2)");
	assert.deepEqual(
		{ hostOnly: cookie.hostOnly, secure: cookie.secure, path: cookie.path },
		{ hostOnly: true, secure: true, path: "/" },
		"a __Host- cookie is host-only, Secure and Path=/",
	);
});
