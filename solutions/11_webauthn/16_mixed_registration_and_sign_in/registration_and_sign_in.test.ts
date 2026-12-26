import assert from "node:assert/strict";
import { test } from "node:test";
import { type Authenticator, createAuthenticator, fromBase64url } from "#kit/authenticator.ts";
import { Browser, type Page } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { ATTACKER_ORIGIN, ORIGIN, RP_ID } from "../fixtures/ceremony.ts";
import { createApp } from "./registration_and_sign_in.ts";

export const shipped_failure = "a registration written on another origin must be refused";

function world(): { browser: Browser; visit: () => Promise<Page> } {
	const app = createApp();
	const visit = async (): Promise<Page> => {
		const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
		browser.serve(ORIGIN, app);
		return browser.open(`${ORIGIN}/`);
	};
	const browser = new Browser({ clock: createClock(Date.UTC(2026, 11, 1)) });
	browser.serve(ORIGIN, app);
	return { browser, visit };
}

async function post(page: Page, path: string, body: unknown): Promise<Response> {
	return page.fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
}

async function register(page: Page, authenticator: Authenticator, name: string, origin = ORIGIN): Promise<Response> {
	const options = (await (await post(page, "/register/options", { name })).json()) as { challenge: string; userId: string };
	const registration = await authenticator.register({
		rpId: RP_ID,
		origin,
		challenge: fromBase64url(options.challenge),
		userHandle: new TextEncoder().encode(options.userId),
		userVerified: true,
		attestation: "none",
	});
	return post(page, "/register/finish", { response: registration.json });
}

async function signIn(
	page: Page,
	authenticator: Authenticator,
	tweak?: (json: { response: { userHandle: string } }) => void,
): Promise<Response> {
	const options = (await (await post(page, "/login/options", {})).json()) as { challenge: string };
	const assertion = await authenticator.authenticate({
		rpId: RP_ID,
		origin: ORIGIN,
		challenge: fromBase64url(options.challenge),
		userVerified: true,
	});
	tweak?.(assertion.json);
	return post(page, "/login/finish", { response: assertion.json });
}

async function whoami(page: Page): Promise<string> {
	const response = await page.fetch("/me");
	return response.status === 200 ? await response.text() : "anonymous";
}

test("a registration written on a look-alike origin is refused", async () => {
	const { browser } = world();
	const page = await browser.open(`${ORIGIN}/`);
	const authenticator = createAuthenticator({ algorithm: "ES256", kind: "synced" });
	const refused = await register(page, authenticator, "mallory", ATTACKER_ORIGIN);
	assert.equal(
		refused.status,
		400,
		"a registration written on another origin must be refused: compare the origin as a whole string (WebAuthn Level 3 section 13.4.9)",
	);
	assert.equal((await register(page, authenticator, "mallory", `${ORIGIN}:8443`)).status, 400, "a port is a different origin");
});

test("a userHandle swapped for another account is refused, and the session is not the victim's", async () => {
	const { visit } = world();
	const [victimPage, attackerPage] = [await visit(), await visit()];
	const alice = createAuthenticator({ algorithm: "ES256", kind: "synced" });
	const mallory = createAuthenticator({ algorithm: "Ed25519", kind: "synced" });
	assert.equal((await register(victimPage, alice, "alice")).status, 204);
	assert.equal((await register(attackerPage, mallory, "mallory")).status, 204);
	const victimHandle = (await alice.authenticate({ rpId: RP_ID, origin: ORIGIN, challenge: new Uint8Array(32), userVerified: true })).json
		.response.userHandle;
	await signIn(attackerPage, mallory, (json) => {
		json.response.userHandle = victimHandle;
	});
	assert.notEqual(
		await whoami(attackerPage),
		"alice",
		"a userHandle that is not the credential's owner must be refused: it is not signed (WebAuthn Level 3 section 7.2)",
	);
});

test("the session cookie is HttpOnly, Secure and host-only, so a script on the page cannot read it", async () => {
	const { browser } = world();
	const page = await browser.open(`${ORIGIN}/`);
	const authenticator = createAuthenticator({ algorithm: "ES256", kind: "synced" });
	assert.equal((await register(page, authenticator, "alice")).status, 204);
	assert.equal((await signIn(page, authenticator)).status, 204);
	const cookie = browser.jar.list().find((entry) => entry.name === "__Host-session");
	assert.ok(cookie, "signing in sets __Host-session");
	assert.equal(cookie.httpOnly, true, "the session cookie must be HttpOnly (NIST SP 800-63B-4 section 5.1.1)");
	assert.equal(cookie.secure, true);
	assert.equal(page.cookie.includes("__Host-session"), false, "a script must not read the session");
});

test("registering and signing in works end to end, and a ceremony cannot be used twice", async () => {
	const { browser } = world();
	const page = await browser.open(`${ORIGIN}/`);
	const authenticator = createAuthenticator({ algorithm: "ES256", kind: "device-bound" });
	assert.equal((await register(page, authenticator, "alice")).status, 204);
	const options = (await (await post(page, "/login/options", {})).json()) as { challenge: string };
	const assertion = await authenticator.authenticate({
		rpId: RP_ID,
		origin: ORIGIN,
		challenge: fromBase64url(options.challenge),
		userVerified: true,
	});
	assert.equal((await post(page, "/login/finish", { response: assertion.json })).status, 204);
	assert.equal(await whoami(page), "alice");
	assert.equal((await post(page, "/login/finish", { response: assertion.json })).status, 400, "the challenge was used up");
});

test("an assertion without user verification is refused", async () => {
	const { browser } = world();
	const page = await browser.open(`${ORIGIN}/`);
	const authenticator = createAuthenticator({ algorithm: "ES256", kind: "synced" });
	assert.equal((await register(page, authenticator, "alice")).status, 204);
	const options = (await (await post(page, "/login/options", {})).json()) as { challenge: string };
	const assertion = await authenticator.authenticate({
		rpId: RP_ID,
		origin: ORIGIN,
		challenge: fromBase64url(options.challenge),
		userVerified: false,
	});
	assert.equal((await post(page, "/login/finish", { response: assertion.json })).status, 400, "user verification is required");
});
