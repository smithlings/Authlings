import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApp } from "./mixed_login_form.ts";

export const shipped_failure = "login CSRF";

const origin = "https://app.example.com";
const hour = 3_600_000;

function world(): { browser: Browser; clock: ReturnType<typeof createClock>; app: ReturnType<typeof createApp> } {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const app = createApp(clock.now);
	const browser = new Browser({ clock });
	browser.serve(origin, app);
	return { browser, clock, app };
}

async function signIn(browser: Browser, username: string, password: string): Promise<number | undefined> {
	const form = await browser.open(`${origin}/login`);
	const csrf = /name="csrf" value="([^"]+)"/.exec((await form.response?.text()) ?? "")?.[1] ?? "";
	const done = await form.submit("/login", { username, password, csrf });
	return done.response?.status;
}

async function whoami(browser: Browser): Promise<string> {
	const page = await browser.open(`${origin}/me`);
	return page.response?.status === 200 ? await page.response.text() : "anonymous";
}

test("a login posted from another site is refused: login CSRF", async () => {
	const { browser } = world();
	await browser.pageAt("https://attacker.invalid/").submit(`${origin}/login`, { username: "mallory", password: "pw-mallory" });
	assert.equal(
		await whoami(browser),
		"anonymous",
		"login CSRF: a login post without the form's CSRF token must be refused, or the victim is signed in as the attacker (OWASP CSRF Prevention Cheat Sheet)",
	);
});

test("a login posted from a sibling subdomain without the token is refused", async () => {
	const { browser } = world();
	await browser.open(`${origin}/login`);
	await browser.pageAt("https://blog.example.com/").submit(`${origin}/login`, { username: "mallory", password: "pw-mallory" });
	assert.equal(await whoami(browser), "anonymous", "the pre-session cookie rides along from a sibling, so the token is what stops it");
});

test("the pre-login ID is dead after login (session fixation)", async () => {
	const { browser: attacker, app } = world();
	await attacker.open(`${origin}/login`);
	const planted = attacker.jar.list()[0]?.value ?? "";
	const victim = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	victim.serve(origin, app);
	victim.pageAt(`${origin}/`).setCookie(`__Host-session=${planted}; Path=/; Secure`);
	assert.equal(await signIn(victim, "alice", "pw-alice"), 200);
	assert.equal(await whoami(attacker), "anonymous", "login must issue a new session ID (RFC 6265bis section 8.4)");
});

test("a session ID copied before logout is refused after it", async () => {
	const { browser, app } = world();
	await signIn(browser, "alice", "pw-alice");
	const copied = browser.jar.list()[0]?.value ?? "";
	await (await browser.open(`${origin}/me`)).submit("/logout", {});
	const thief = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	thief.serve(origin, app);
	thief.pageAt(`${origin}/`).setCookie(`__Host-session=${copied}; Path=/; Secure`);
	assert.equal(
		await whoami(thief),
		"anonymous",
		"the copied ID still works after logout: delete the session on the server (NIST SP 800-63B-4 section 5.1)",
	);
});

test("a real login works and the cookie is host-only, Secure and HttpOnly", async () => {
	const { browser } = world();
	assert.equal(await signIn(browser, "alice", "pw-alice"), 200);
	assert.equal(await whoami(browser), "alice");
	const cookie = browser.jar.list()[0];
	assert.deepEqual(
		{ name: cookie?.name, hostOnly: cookie?.hostOnly, secure: cookie?.secure, httpOnly: cookie?.httpOnly },
		{ name: "__Host-session", hostOnly: true, secure: true, httpOnly: true },
	);
});

test("an unknown user and a wrong password get the same answer", async () => {
	const { browser } = world();
	const unknown = await signIn(browser, "nobody", "pw-nobody");
	const wrong = await signIn(browser, "alice", "wrong");
	assert.equal(unknown, 401);
	assert.equal(wrong, 401, "the failure must not say which of the two was wrong (chapter 04, errors that leak which check failed)");
});

test("a session ends after an hour idle and after a day of use", async () => {
	const { browser, clock } = world();
	await signIn(browser, "alice", "pw-alice");
	clock.advance(hour);
	assert.equal(await whoami(browser), "anonymous", "one hour idle ends the session (NIST SP 800-63B-4 section 2.2.3)");
	await signIn(browser, "alice", "pw-alice");
	for (let step = 0; step < 47; step++) {
		clock.advance(30 * 60_000);
		assert.equal(await whoami(browser), "alice");
	}
	clock.advance(30 * 60_000);
	assert.equal(
		await whoami(browser),
		"anonymous",
		"24 hours after login the session ends however busy it is (NIST SP 800-63B-4 section 2.2.3)",
	);
});
