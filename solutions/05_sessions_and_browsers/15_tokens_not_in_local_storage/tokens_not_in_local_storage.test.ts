import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser, type Page } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApp } from "./tokens_not_in_local_storage.ts";

export const shipped_failure = "a script on the page must not be able to take a working credential";

const origin = "https://app.example.com";

/** The front-end: it logs in with fetch and keeps a token in localStorage if the server sends one. */
async function singlePageLogin(page: Page, username: string, password: string): Promise<void> {
	const response = await page.fetch("/login", { method: "POST", body: new URLSearchParams({ username, password }) });
	const type = response.headers.get("content-type") ?? "";
	const body: unknown = type.includes("json") ? await response.json() : undefined;
	if (typeof body === "object" && body !== null && "token" in body && typeof body.token === "string") {
		page.localStorage.set("token", body.token);
	}
}

async function whoami(page: Page): Promise<string> {
	const token = page.localStorage.get("token");
	const headers = token === undefined ? undefined : { authorization: `Bearer ${token}` };
	return (await page.fetch("/me", { headers })).text();
}

test("the user is signed in after the front-end logs in", async () => {
	const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	browser.serve(origin, createApp());
	const page = browser.pageAt(`${origin}/`);
	await singlePageLogin(page, "alice", "pw-alice");
	assert.equal(await whoami(page), "alice");
});

test("a script injected into the page cannot carry the credential away", async () => {
	const app = createApp();
	const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	browser.serve(origin, app);
	await singlePageLogin(browser.pageAt(`${origin}/`), "alice", "pw-alice");

	// The injected script runs in the same origin: it reads localStorage and document.cookie.
	const xss = browser.pageAt(`${origin}/`);
	assert.equal(await whoami(xss), "alice", "the page is signed in, so a script can still act as the user while the page is open");
	const loot = [...xss.localStorage.values(), ...xss.cookie.split("; ").map((pair) => pair.slice(pair.indexOf("=") + 1))].filter(
		(value) => value !== "",
	);
	for (const stolen of loot) {
		for (const headers of [{ authorization: `Bearer ${stolen}` }, { cookie: `__Host-session=${stolen}` }]) {
			const replay = await app(new Request(`${origin}/me`, { headers }));
			assert.equal(
				replay.status,
				401,
				"a script on the page must not be able to take a working credential: keep the session in an HttpOnly cookie (OWASP Session Management Cheat Sheet)",
			);
		}
	}
});
