import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApp } from "./logout_revokes.ts";

export const shipped_failure = "still works after logout";

const origin = "https://app.example.com";

test("a session ID copied before logout is refused after it", async () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const app = createApp();
	const victim = new Browser({ clock });
	victim.serve(origin, app);
	const home = await victim.open(`${origin}/`);
	const signedIn = await home.submit("/login", { username: "alice", password: "pw-alice" });
	const cookie = victim.jar.list().find((entry) => entry.name === "session");
	assert.ok(cookie !== undefined, "login sets the session cookie");
	await signedIn.submit("/logout", {});

	const thief = new Browser({ clock });
	thief.serve(origin, app);
	thief.pageAt(`${origin}/`).setCookie(`session=${cookie.value}; Path=/; Secure`);
	const seen = await thief.open(`${origin}/me`);
	assert.equal(
		seen.response?.status,
		401,
		"the copied session ID still works after logout: the server must delete the session (NIST SP 800-63B-4 section 5.1)",
	);
});

test("logout also clears the browser's cookie", async () => {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const browser = new Browser({ clock });
	browser.serve(origin, createApp());
	const home = await browser.open(`${origin}/`);
	const signedIn = await home.submit("/login", { username: "alice", password: "pw-alice" });
	await signedIn.submit("/logout", {});
	assert.equal(browser.jar.list().length, 0, "the cookie is removed from the browser as well");
	assert.equal((await browser.open(`${origin}/me`)).response?.status, 401);
});
