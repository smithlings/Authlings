import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { es256KeyPair } from "#kit/keys.ts";
import type { Json } from "../fixtures/jws.ts";
import { createProvider, type Handler, issuer } from "../fixtures/provider.ts";
import { type Account, type Flow, finishLogin, loadConfiguration, startLogin } from "./real_openid_client.ts";

export const shipped_failure = "nOAuth";

const shop = "https://shop.example.com";
const redirectUri = `${shop}/callback`;
const start = Date.UTC(2026, 11, 1);
const keys = await es256KeyPair();

// openid-client reads Date.now() to check exp and iat, so Date is pinned to the same instant as the kit clock.
before(() => {
	test.mock.timers.enable({ apis: ["Date"], now: start });
});
after(() => {
	test.mock.timers.reset();
});

const asFetch =
	(handler: Handler): typeof fetch =>
	(input, init) =>
		handler(new Request(input, init));

/** The shop: one flow per browser, kept server-side under the __Host-flow cookie, and a session under __Host-session. */
function shopApp(config: Awaited<ReturnType<typeof loadConfiguration>>, accounts: Account[]): Handler {
	const flows = new Map<string, Flow>();
	const sessions = new Map<string, string>();
	let counter = 0;
	const cookie = (request: Request, name: string): string | undefined =>
		new RegExp(`${name}=([^;]+)`).exec(request.headers.get("cookie") ?? "")?.[1];
	const attributes = "Path=/; Secure; HttpOnly; SameSite=Lax";
	return async (request) => {
		const url = new URL(request.url);
		if (url.pathname === "/login") {
			const { location, flow } = await startLogin(config, redirectUri);
			const id = `flow-${++counter}`;
			flows.set(id, flow);
			const headers = new Headers({ location: location.href });
			headers.append("set-cookie", `__Host-flow=${id}; ${attributes}`);
			return new Response(null, { status: 302, headers });
		}
		if (url.pathname === "/callback") {
			const flowId = cookie(request, "__Host-flow");
			try {
				const account = await finishLogin(config, url, flowId === undefined ? undefined : flows.get(flowId), accounts);
				const id = `session-${++counter}`;
				sessions.set(id, account.id);
				const headers = new Headers({ location: "/me" });
				headers.append("set-cookie", `__Host-session=${id}; ${attributes}`);
				return new Response(null, { status: 302, headers });
			} catch (error) {
				return new Response(error instanceof Error ? error.message : "refused", { status: 400 });
			}
		}
		if (url.pathname === "/me") {
			const account = sessions.get(cookie(request, "__Host-session") ?? "");
			return account === undefined ? new Response("anonymous", { status: 401 }) : new Response(account);
		}
		return new Response("not found", { status: 404 });
	};
}

interface World {
	browser: Browser;
	accounts: Account[];
}

/** Alice already has an account at the shop, made when she first signed in with this provider. */
async function world(mutate?: (claims: Json) => Json): Promise<World> {
	const clock = createClock(start);
	const provider = createProvider({ now: clock.now, keys, ...(mutate === undefined ? {} : { mutate }) });
	const config = await loadConfiguration(new URL(issuer), "shop-web", asFetch(provider));
	const accounts: Account[] = [{ id: "acct-1", issuer, sub: "u-alice", email: "alice@example.com" }];
	const browser = new Browser({ clock });
	browser.serve(shop, shopApp(config, accounts));
	browser.serve(issuer, provider);
	return { browser, accounts };
}

async function signIn(browser: Browser, sub: string, email: string): Promise<string> {
	await browser.open(`${issuer}/signin?sub=${sub}&email=${encodeURIComponent(email)}`);
	await browser.open(`${shop}/login`);
	return (await (await browser.open(`${shop}/me`)).response?.text()) ?? "";
}

test("a user who signs in is given their own account", async () => {
	const { browser } = await world();
	assert.equal(await signIn(browser, "u-alice", "alice@example.com"), "acct-1");
});

test("regression check: the library refuses an ID token for another client, another issuer, an expired one, and a wrong or missing nonce", async () => {
	const iat = Math.floor(start / 1000);
	const cases: Record<string, (claims: Json) => Json> = {
		"another client": (claims) => ({ ...claims, aud: "blog-web" }),
		"another issuer": (claims) => ({ ...claims, iss: "https://id.attacker.invalid" }),
		expired: (claims) => ({ ...claims, iat: iat - 600, exp: iat - 300 }),
		"a nonce from another login": (claims) => ({ ...claims, nonce: "n-0S6_WzA2Mj" }),
		"no nonce": ({ nonce: _sent, ...claims }) => claims,
	};
	for (const [name, mutate] of Object.entries(cases)) {
		const { browser } = await world(mutate);
		assert.equal(
			await signIn(browser, "u-alice", "alice@example.com"),
			"anonymous",
			`an ID token with ${name} must be refused (OpenID Connect Core 1.0 section 3.1.3.7)`,
		);
	}
});

test("a user who signs in as someone else's email is not given that account", async () => {
	const { browser, accounts } = await world();
	const account = await signIn(browser, "u-mallory", "alice@example.com");
	assert.notEqual(
		account,
		"acct-1",
		"nOAuth: the email claim is chosen by the user at the provider, so the account is found by iss and sub (OpenID Connect Core 1.0 section 5.7)",
	);
	assert.equal(accounts.length, 2, "the attacker's identity is a new user");
});

test("a user who changes their email keeps their account", async () => {
	const { browser, accounts } = await world();
	assert.equal(
		await signIn(browser, "u-alice", "alice@example.org"),
		"acct-1",
		"iss and sub are the identity, and the email is a property",
	);
	assert.equal(accounts.length, 1);
});
