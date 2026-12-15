import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createClient, type Handler } from "./mixed_oauth.ts";

export const shipped_failure = "login CSRF: the victim";

const shop = "https://shop.example.com";
const idp = "https://id.example.com";

/** An authorization server that sends iss, enforces PKCE where a code has a challenge, and counts token requests. */
function authorizationServer(): { handler: Handler; tokenRequests: () => number } {
	const codes = new Map<string, { user: string; challenge: string | null }>();
	let tokenRequests = 0;
	const handler: Handler = async (request) => {
		const url = new URL(request.url);
		if (url.pathname === "/signin") {
			return new Response("signed in", {
				headers: { "set-cookie": `__Host-as_user=${url.searchParams.get("user")}; Path=/; Secure; HttpOnly; SameSite=Lax` },
			});
		}
		if (url.pathname === "/authorize") {
			const user = /__Host-as_user=([^;]+)/.exec(request.headers.get("cookie") ?? "")?.[1];
			if (user === undefined) return new Response("sign in first", { status: 401 });
			const code = `code-${codes.size + 1}`;
			codes.set(code, { user, challenge: url.searchParams.get("code_challenge") });
			const back = new URL(url.searchParams.get("redirect_uri") ?? "");
			back.searchParams.set("code", code);
			back.searchParams.set("state", url.searchParams.get("state") ?? "");
			back.searchParams.set("iss", idp);
			return new Response(null, { status: 302, headers: { location: back.href } });
		}
		if (url.pathname === "/token") {
			tokenRequests++;
			const form = new URLSearchParams(await request.text());
			const issued = codes.get(form.get("code") ?? "");
			const verifier = form.get("code_verifier");
			const fits =
				issued?.challenge == null
					? verifier === null
					: verifier !== null && createHash("sha256").update(verifier).digest("base64url") === issued.challenge;
			if (issued === undefined || !fits) return Response.json({ error: "invalid_grant" }, { status: 400 });
			codes.delete(form.get("code") ?? "");
			return Response.json({ access_token: "at-1", token_type: "Bearer", sub: issued.user });
		}
		return new Response("not found", { status: 404 });
	};
	return { handler, tokenRequests: () => tokenRequests };
}

function world(): { newBrowser: () => Browser; tokenRequests: () => number } {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const as = authorizationServer();
	const app = createClient({
		clientId: "shop-web",
		issuer: idp,
		authorizeEndpoint: `${idp}/authorize`,
		tokenEndpoint: `${idp}/token`,
		redirectUri: `${shop}/callback`,
		fetch: (input, init) => as.handler(new Request(input, init)),
	});
	return {
		tokenRequests: as.tokenRequests,
		newBrowser() {
			const browser = new Browser({ clock });
			browser.serve(shop, app);
			browser.serve(idp, as.handler);
			return browser;
		},
	};
}

/** Signs in at the server and walks /login up to the callback URL without opening it. */
async function loginUpToCallback(browser: Browser, user: string, options: { stripPkce?: boolean } = {}): Promise<URL> {
	const signedIn = await browser.open(`${idp}/signin?user=${user}`);
	const toIdp = await signedIn.navigate(`${shop}/login`, { redirect: "manual" });
	const authorize = new URL(toIdp.response?.headers.get("location") ?? "");
	if (options.stripPkce) {
		authorize.searchParams.delete("code_challenge");
		authorize.searchParams.delete("code_challenge_method");
	}
	const toCallback = await toIdp.navigate(authorize, { redirect: "manual" });
	return new URL(toCallback.response?.headers.get("location") ?? "");
}

test("a user who logs in is signed in", async () => {
	const browser = world().newBrowser();
	await browser.open(`${idp}/signin?user=alice`);
	const page = await browser.open(`${shop}/login`);
	assert.equal(await page.response?.text(), "alice");
});

test("a callback from the attacker's login does not sign the victim in as the attacker", async () => {
	const { newBrowser } = world();
	const callback = await loginUpToCallback(newBrowser(), "mallory", { stripPkce: true });
	const victim = newBrowser();
	await victim.open(callback);
	const me = await victim.open(`${shop}/me`);
	assert.notEqual(
		await me.response?.text(),
		"mallory",
		"login CSRF: the victim has no login in progress and must be refused (RFC 6749 section 10.12)",
	);
});

test("a callback with another state is refused before the code is redeemed", async () => {
	const { newBrowser, tokenRequests } = world();
	const browser = newBrowser();
	const callback = await loginUpToCallback(browser, "alice");
	callback.searchParams.set("state", "chosen-by-the-attacker");
	const page = await browser.open(callback);
	assert.equal(page.response?.status, 400, "a state that is not this browser's must be refused (RFC 6749 section 10.12)");
	assert.equal(tokenRequests(), 0, "the code must not reach the token endpoint when the state is wrong");
});

test("a response from another issuer or with no iss is refused before the code is redeemed", async () => {
	const { newBrowser, tokenRequests } = world();
	const browser = newBrowser();
	const callback = await loginUpToCallback(browser, "alice");
	const foreign = new URL(callback);
	foreign.searchParams.set("iss", "https://id.attacker.invalid");
	assert.equal(
		(await browser.open(foreign)).response?.status,
		400,
		"mix-up: iss is not the issuer this login was sent to (RFC 9207 section 2.4)",
	);
	const missing = new URL(callback);
	missing.searchParams.delete("iss");
	assert.equal(
		(await browser.open(missing)).response?.status,
		400,
		"this server sends iss, so a response without it is refused (RFC 9207 section 2.4)",
	);
	assert.equal(tokenRequests(), 0);
});

test("the session id is new at login and the cookie is __Host-, Secure, HttpOnly and Lax", async () => {
	const browser = world().newBrowser();
	await browser.open(`${idp}/signin?user=alice`);
	const callback = await loginUpToCallback(browser, "alice");
	const before = browser.jar.list().find((cookie) => cookie.name === "__Host-flow");
	await browser.open(callback);
	const session = browser.jar.list().find((cookie) => cookie.name === "__Host-session");
	assert.ok(session, "the session cookie must be named __Host-session");
	assert.equal(
		session.secure && session.httpOnly && session.sameSite === "Lax",
		true,
		"the session cookie must be Secure, HttpOnly and SameSite=Lax",
	);
	assert.notEqual(session.value, before?.value, "the session id must be new at login, not the id from before (session fixation)");
});

test("a callback URL works once", async () => {
	const { newBrowser, tokenRequests } = world();
	const browser = newBrowser();
	const callback = await loginUpToCallback(browser, "alice");
	assert.equal((await browser.open(callback)).response?.status, 200);
	const before = tokenRequests();
	assert.equal(
		(await browser.open(callback)).response?.status,
		400,
		"a login that was used must be forgotten, so a replayed callback is refused",
	);
	assert.equal(tokenRequests(), before, "a replayed callback must be refused before it reaches the token endpoint");
});
