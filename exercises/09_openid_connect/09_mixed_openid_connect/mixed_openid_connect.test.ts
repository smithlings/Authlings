import assert from "node:assert/strict";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { es256KeyPair } from "#kit/keys.ts";
import { b64url, type Json, signJwt } from "../fixtures/jws.ts";
import { createProvider, type Handler, issuer } from "../fixtures/provider.ts";
import { type Account, createClient } from "./mixed_openid_connect.ts";

export const shipped_failure = "issued to another client";

const shop = "https://shop.example.com";
const start = Date.UTC(2026, 11, 1);
const keys = await es256KeyPair();
const strangerKeys = await es256KeyPair();

interface World {
	browser: Browser;
	accounts: Account[];
	tokenRequests: () => number;
}

/** Alice already has an account at the shop. rewriteIdToken changes the token response, to send what a forged provider would. */
function world(options: { mutate?: (claims: Json) => Json; rewriteIdToken?: (payload: Json) => Promise<string> } = {}): World {
	const clock = createClock(start);
	const provider = createProvider({ now: clock.now, keys, ...(options.mutate === undefined ? {} : { mutate: options.mutate }) });
	let tokenRequests = 0;
	const op: Handler = async (request) => {
		const response = await provider(request);
		if (new URL(request.url).pathname !== "/token") return response;
		tokenRequests++;
		const rewrite = options.rewriteIdToken;
		if (rewrite === undefined || !response.ok) return response;
		const body: unknown = await response.json();
		if (typeof body !== "object" || body === null) return response;
		const idToken = "id_token" in body && typeof body.id_token === "string" ? body.id_token : "";
		const payload: Json = JSON.parse(Buffer.from(idToken.split(".")[1] ?? "", "base64url").toString("utf8"));
		return Response.json({ ...body, id_token: await rewrite(payload) });
	};
	const accounts: Account[] = [{ id: "acct-1", issuer, sub: "u-alice", email: "alice@example.com" }];
	const app = createClient({
		clientId: "shop-web",
		issuer,
		authorizeEndpoint: `${issuer}/authorize`,
		tokenEndpoint: `${issuer}/token`,
		jwksUri: `${issuer}/jwks`,
		redirectUri: `${shop}/callback`,
		fetch: (input, init) => op(new Request(input, init)),
		now: clock.now,
		accounts,
	});
	const browser = new Browser({ clock });
	browser.serve(shop, app);
	browser.serve(issuer, op);
	return { browser, accounts, tokenRequests: () => tokenRequests };
}

async function signInAt(browser: Browser, sub: string, email: string): Promise<void> {
	await browser.open(`${issuer}/signin?sub=${sub}&email=${encodeURIComponent(email)}`);
}

/** Signs in at the provider, then walks /login up to the callback URL without opening it. */
async function loginUpToCallback(browser: Browser, sub: string, email: string): Promise<URL> {
	const signedIn = await browser.open(`${issuer}/signin?sub=${sub}&email=${encodeURIComponent(email)}`);
	const toProvider = await signedIn.navigate(`${shop}/login`, { redirect: "manual" });
	const toCallback = await toProvider.navigate(new URL(toProvider.response?.headers.get("location") ?? ""), { redirect: "manual" });
	return new URL(toCallback.response?.headers.get("location") ?? "");
}

async function me(browser: Browser): Promise<string> {
	return (await (await browser.open(`${shop}/me`)).response?.text()) ?? "";
}

test("a user who signs in is given their account", async () => {
	const { browser } = world();
	await signInAt(browser, "u-alice", "alice@example.com");
	const page = await browser.open(`${shop}/login`);
	assert.equal(await page.response?.text(), "acct-1");
});

test("an ID token issued to another client is refused", async () => {
	const { browser } = world({ mutate: (claims) => ({ ...claims, aud: "blog-web" }) });
	await signInAt(browser, "u-alice", "alice@example.com");
	await browser.open(`${shop}/login`);
	assert.equal(
		await me(browser),
		"anonymous",
		"the ID token was issued to another client, so it must be refused (OpenID Connect Core 1.0 section 3.1.3.7)",
	);
});

test("an ID token that lists an audience this client does not trust is refused", async () => {
	const { browser } = world({ mutate: (claims) => ({ ...claims, aud: ["shop-web", "analytics-web"], azp: "shop-web" }) });
	await signInAt(browser, "u-alice", "alice@example.com");
	await browser.open(`${shop}/login`);
	assert.equal(
		await me(browser),
		"anonymous",
		"analytics-web is not trusted, so the token must be rejected (OpenID Connect Core 1.0 section 3.1.3.7)",
	);
});

test("an ID token with another login's nonce, or none, is refused", async () => {
	for (const mutate of [
		(claims: Json): Json => ({ ...claims, nonce: "n-0S6_WzA2Mj" }),
		({ nonce: _sent, ...claims }: Json): Json => claims,
	]) {
		const { browser } = world({ mutate });
		await signInAt(browser, "u-alice", "alice@example.com");
		await browser.open(`${shop}/login`);
		assert.equal(
			await me(browser),
			"anonymous",
			"the nonce must be the one this browser sent (OpenID Connect Core 1.0 section 3.1.3.7, RFC 9700 section 4.5.3.2)",
		);
	}
});

test("a user whose email is another user's email is not given that user's account", async () => {
	const { browser, accounts } = world();
	await signInAt(browser, "u-mallory", "alice@example.com");
	await browser.open(`${shop}/login`);
	assert.notEqual(
		await me(browser),
		"acct-1",
		"nOAuth: the email is chosen by the user at the provider, so accounts are found by iss and sub (OpenID Connect Core 1.0 section 5.7)",
	);
	assert.equal(accounts.length, 2, "the attacker's identity is a new user");
});

test("the session id is new at login and the cookie is __Host-, Secure, HttpOnly and Lax", async () => {
	const { browser } = world();
	const callback = await loginUpToCallback(browser, "u-alice", "alice@example.com");
	const before = browser.jar.list().find((cookie) => cookie.name === "__Host-flow");
	await browser.open(callback);
	const session = browser.jar.list().find((cookie) => cookie.name === "__Host-session");
	assert.ok(session, "the session cookie must be named __Host-session");
	assert.equal(
		session.secure && session.httpOnly && session.sameSite === "Lax",
		true,
		"the session cookie must be Secure, HttpOnly and SameSite=Lax",
	);
	assert.notEqual(session.value, before?.value, "the session id must be new at login and must not reuse the flow id (session fixation)");
});

test("regression check: an ID token signed with another key, or with alg none, is refused", async () => {
	const forged: Array<(payload: Json) => Promise<string>> = [
		(payload) => signJwt({ alg: "ES256", kid: "op-key-1" }, payload, strangerKeys.privateKey),
		async (payload) => `${b64url(JSON.stringify({ alg: "none" }))}.${b64url(JSON.stringify(payload))}.`,
	];
	for (const rewriteIdToken of forged) {
		const { browser } = world({ rewriteIdToken });
		await signInAt(browser, "u-alice", "alice@example.com");
		await browser.open(`${shop}/login`);
		assert.equal(
			await me(browser),
			"anonymous",
			"the signature must verify with the issuer's key and alg none is never accepted (RFC 8725 section 3.1)",
		);
	}
});

test("regression check: a callback with another state is refused before the code is redeemed", async () => {
	const { browser, tokenRequests } = world();
	const callback = await loginUpToCallback(browser, "u-alice", "alice@example.com");
	const otherState = new URL(callback);
	otherState.searchParams.set("state", "chosen-by-the-attacker");
	assert.equal(
		(await browser.open(otherState)).response?.status,
		400,
		"a state that is not this login's must be refused (RFC 6749 section 10.12)",
	);
	assert.equal(tokenRequests(), 0, "the code must not reach the token endpoint when the state is wrong");
});
