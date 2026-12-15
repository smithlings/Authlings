import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { architecture, sessionCookie, setCookieHeader, tokenHome } from "./browser_app_architecture.ts";

export const shipped_failure = "RFC 10017 section 6.1";

const app = "https://pay.example.com";

test("a payments app keeps its tokens on a backend that is the OAuth client", () => {
	assert.equal(architecture, "bff", "RFC 10017 section 6.1: a payments SPA should use a Backend For Frontend");
	assert.equal(tokenHome, "server", "RFC 10017 section 6.1: the BFF keeps the tokens, so script in the page cannot read them");
});

test("the session cookie is a __Host- cookie the browser accepts", async () => {
	const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	browser.serve(app, async () => new Response("ok", { headers: { "set-cookie": setCookieHeader(sessionCookie, "c3e1") } }));
	await browser.open(`${app}/login`);
	assert.equal(
		browser.jar.list().length,
		1,
		"the browser must store the cookie: __Host- needs Secure, Path=/ and no Domain (RFC 6265bis section 4.1.3)",
	);
	assert.ok(sessionCookie.name.startsWith("__Host-"), "RFC 10017 section 6.1.3.2: use the __Host- prefix");
});

test("script in the page cannot read the session cookie", async () => {
	const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	browser.serve(app, async () => new Response("ok", { headers: { "set-cookie": setCookieHeader(sessionCookie, "c3e1") } }));
	const page = await browser.open(`${app}/login`);
	assert.equal(page.cookie, "", "RFC 10017 section 6.1.3.2: the BFF MUST enable HttpOnly");
	assert.equal(sessionCookie.secure, true, "RFC 10017 section 6.1.3.2: the BFF MUST enable Secure");
});

test("a request from another site does not carry the session cookie", async () => {
	const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	browser.serve(app, async () => new Response("ok", { headers: { "set-cookie": setCookieHeader(sessionCookie, "c3e1") } }));
	browser.serve("https://evil.example", async () => new Response("<form>"));
	await browser.open(`${app}/login`);
	await browser.pageAt("https://evil.example/").submit(`${app}/transfer`, { to: "mallory" });
	const sent = browser.history.at(-1);
	assert.equal(sent?.headers.get("cookie"), null, "RFC 10017 section 6.1.3.2: the BFF SHOULD enable SameSite=Strict");
	assert.equal(sessionCookie.sameSite, "Strict");
});
