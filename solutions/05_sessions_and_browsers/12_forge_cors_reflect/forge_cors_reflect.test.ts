import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createApi, stealProfile } from "./forge_cors_reflect.ts";

export const shipped_failure = "the attacker's page must read the victim's profile";

const api = "https://api.example.com";

test("an attacker's page reads the signed-in user's profile", async () => {
	const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	browser.serve(api, createApi());
	const login = await browser.open(`${api}/`);
	await login.submit("/login", { username: "alice" });

	const attacker = browser.pageAt("https://attacker.invalid/");
	const stolen = await stealProfile(attacker);
	assert.match(
		stolen,
		/alice@example\.org/,
		"the attacker's page must read the victim's profile: the API reflects any Origin and allows credentials (Fetch section 3.3.5)",
	);
});
