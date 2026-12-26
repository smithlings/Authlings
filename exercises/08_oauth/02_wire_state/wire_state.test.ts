import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { createClientApp, type Handler } from "./app.ts";
import { exchangeCode } from "./callback.ts";
import { authorizationUrl } from "./redirect.ts";

export const shipped_failure = "login CSRF: the victim";

const shop = "https://shop.example.com";
const idp = "https://id.example.com";

/** An authorization server with one sign-in page ("/signin?user=alice") and the two OAuth endpoints. */
function authorizationServer(): Handler {
	const codes = new Map<string, string>();
	return async (request) => {
		const url = new URL(request.url);
		if (url.pathname === "/signin") {
			const user = url.searchParams.get("user") ?? "";
			return new Response("signed in", { headers: { "set-cookie": `__Host-as_user=${user}; Path=/; Secure; HttpOnly; SameSite=Lax` } });
		}
		if (url.pathname === "/authorize") {
			const user = /__Host-as_user=([^;]+)/.exec(request.headers.get("cookie") ?? "")?.[1];
			if (user === undefined) return new Response("sign in first", { status: 401 });
			const code = `code-${codes.size + 1}-${user}`;
			codes.set(code, user);
			const back = new URL(url.searchParams.get("redirect_uri") ?? "");
			back.searchParams.set("code", code);
			back.searchParams.set("state", url.searchParams.get("state") ?? "");
			return new Response(null, { status: 302, headers: { location: back.href } });
		}
		if (url.pathname === "/token") {
			const form = new URLSearchParams(await request.text());
			const sub = codes.get(form.get("code") ?? "");
			if (sub === undefined) return Response.json({ error: "invalid_grant" }, { status: 400 });
			codes.delete(form.get("code") ?? "");
			return Response.json({ access_token: "at", token_type: "Bearer", sub });
		}
		return new Response("not found", { status: 404 });
	};
}

/** A browser that can reach the shop and the authorization server, which are shared by every browser of this world. */
function world(): { newBrowser: () => Browser } {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const as = authorizationServer();
	const app = createClientApp({
		origin: shop,
		clientId: "shop-web",
		authorizeEndpoint: `${idp}/authorize`,
		tokenEndpoint: `${idp}/token`,
		fetch: (input, init) => as(new Request(input, init)),
	});
	return {
		newBrowser() {
			const browser = new Browser({ clock });
			browser.serve(shop, app);
			browser.serve(idp, as);
			return browser;
		},
	};
}

test("the redirect builder sends the state it is given", () => {
	const url = authorizationUrl({
		authorizeEndpoint: `${idp}/authorize`,
		clientId: "shop-web",
		redirectUri: `${shop}/callback`,
		state: "s-1",
	});
	assert.equal(url.searchParams.get("state"), "s-1");
	assert.equal(url.searchParams.get("response_type"), "code");
});

test("the callback exchange returns the subject the code was issued for", async () => {
	const fake: typeof fetch = async () => Response.json({ sub: "alice" });
	const sub = await exchangeCode(fake, { tokenEndpoint: `${idp}/token`, clientId: "shop-web", redirectUri: `${shop}/callback`, code: "c" });
	assert.equal(sub, "alice");
});

test("a user who starts a login and comes back is signed in", async () => {
	const browser = world().newBrowser();
	await browser.open(`${idp}/signin?user=alice`);
	const page = await browser.open(`${shop}/login`);
	assert.equal(page.url.pathname, "/me");
	assert.equal(await page.response?.text(), "alice");
});

test("a callback URL from the attacker's login does not sign the victim in as the attacker", async () => {
	const { newBrowser } = world();
	const attacker = newBrowser();
	const victim = newBrowser();

	// The attacker signs in with their own account and starts a login, then stops at the callback.
	const signedIn = await attacker.open(`${idp}/signin?user=mallory`);
	const toIdp = await signedIn.navigate(`${shop}/login`, { redirect: "manual" });
	const toCallback = await toIdp.navigate(toIdp.response?.headers.get("location") ?? "", { redirect: "manual" });
	const callbackUrl = toCallback.response?.headers.get("location") ?? "";
	assert.match(callbackUrl, /\/callback\?code=/, "the attacker must hold a callback URL with a code");

	// The victim opens it, for instance from a link or an image tag.
	await victim.open(callbackUrl);
	const me = await victim.open(`${shop}/me`);
	assert.notEqual(
		await me.response?.text(),
		"mallory",
		"login CSRF: the victim must not end up signed in as the attacker, because /callback did not check the state against this browser (RFC 6749 section 10.12)",
	);
});

test("a callback with no state is refused", async () => {
	const { newBrowser } = world();
	const attacker = newBrowser();
	const victim = newBrowser();
	const signedIn = await attacker.open(`${idp}/signin?user=mallory`);
	const toIdp = await signedIn.navigate(`${shop}/login`, { redirect: "manual" });
	const toCallback = await toIdp.navigate(toIdp.response?.headers.get("location") ?? "", { redirect: "manual" });
	const bare = new URL(toCallback.response?.headers.get("location") ?? "");
	bare.searchParams.delete("state");
	const page = await victim.open(bare);
	assert.equal(page.response?.status, 400, "a callback without state must be refused (RFC 6749 section 10.12)");
});
