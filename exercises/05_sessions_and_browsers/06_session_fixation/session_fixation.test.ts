import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApp } from "./session_fixation.ts";

export const shipped_failure = "the ID the victim logged in with must be dead";

const origin = "https://app.example.com";

interface World {
	attacker: Browser;
	victim: Browser;
	planted: string;
}

/** The attacker holds an anonymous session ID and has written it into the victim's browser. */
async function plant(): Promise<World> {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const app = createApp();
	const attacker = new Browser({ clock });
	attacker.serve(origin, app);
	await attacker.open(`${origin}/`);
	const planted = attacker.jar.list()[0]?.value ?? "";
	const victim = new Browser({ clock });
	victim.serve(origin, app);
	const outcome = victim.pageAt(`${origin}/`).setCookie(`session=${planted}; Path=/; Secure`);
	assert.equal(outcome.outcome, "stored", "the attack needs a way to write the cookie, such as a sibling or an injected script");
	return { attacker, victim, planted };
}

async function status(browser: Browser, path: string): Promise<number> {
	return (await browser.open(`${origin}${path}`)).response?.status ?? 0;
}

test("the planted ID is dead once the victim has logged in", async () => {
	const { attacker, victim } = await plant();
	const page = await victim.open(`${origin}/`);
	await page.submit("/login", { username: "alice", password: "pw-alice" });
	assert.equal(
		await status(attacker, "/me"),
		401,
		"the ID the victim logged in with must be dead: issue a new ID at login (RFC 6265bis section 8.4)",
	);
});

test("the victim keeps a working session under the new ID", async () => {
	const { victim, planted } = await plant();
	const page = await victim.open(`${origin}/`);
	await page.submit("/login", { username: "alice", password: "pw-alice" });
	const cookie = victim.jar.list().find((entry) => entry.name === "session");
	assert.notEqual(cookie?.value, planted, "login must hand out a different ID than the one it received (OWASP Session Management)");
	assert.equal(await (await victim.open(`${origin}/me`)).response?.text(), "alice");
});
