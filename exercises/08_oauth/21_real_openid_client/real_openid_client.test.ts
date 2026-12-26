import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { Browser } from "#kit/browser.ts";
import { createClock } from "#kit/clock.ts";
import { type Flow, finishLogin, loadConfiguration, startLogin } from "./real_openid_client.ts";

export const shipped_failure = "login CSRF: the victim";

const shop = "https://shop.example.com";
const idp = "https://id.example.com";
const evilIdp = "https://id.attacker.invalid";
const redirectUri = `${shop}/callback`;

type Handler = (request: Request) => Promise<Response>;

interface IssuedCode {
	user: string;
	challenge: string | null;
}

/**
 * An authorization server. Its metadata says issuer (which a hostile one can
 * get wrong) and that it sends iss. requirePkce: false is a server that still
 * serves clients without PKCE, as many do.
 */
function authorizationServer(options: { issuer: string; requirePkce: boolean }): Handler {
	const codes = new Map<string, IssuedCode>();
	return async (request) => {
		const url = new URL(request.url);
		if (url.pathname === "/.well-known/openid-configuration") {
			return Response.json({
				issuer: options.issuer,
				authorization_endpoint: `${idp}/authorize`,
				token_endpoint: `${idp}/token`,
				response_types_supported: ["code"],
				authorization_response_iss_parameter_supported: true,
				code_challenge_methods_supported: ["S256"],
			});
		}
		if (url.pathname === "/signin") {
			return new Response("signed in", {
				headers: { "set-cookie": `__Host-as_user=${url.searchParams.get("user")}; Path=/; Secure; HttpOnly; SameSite=Lax` },
			});
		}
		if (url.pathname === "/authorize") {
			const user = /__Host-as_user=([^;]+)/.exec(request.headers.get("cookie") ?? "")?.[1];
			const challenge = url.searchParams.get("code_challenge");
			if (user === undefined || (options.requirePkce && challenge === null)) return new Response("refused", { status: 400 });
			const code = `code-${codes.size + 1}`;
			codes.set(code, { user, challenge });
			const back = new URL(url.searchParams.get("redirect_uri") ?? "");
			back.searchParams.set("code", code);
			back.searchParams.set("state", url.searchParams.get("state") ?? "");
			back.searchParams.set("iss", options.issuer);
			return new Response(null, { status: 302, headers: { location: back.href } });
		}
		if (url.pathname === "/token") {
			const form = new URLSearchParams(await request.text());
			const issued = codes.get(form.get("code") ?? "");
			const verifier = form.get("code_verifier");
			const pkceFits =
				issued?.challenge == null
					? verifier === null
					: verifier !== null && createHash("sha256").update(verifier).digest("base64url") === issued.challenge;
			if (issued === undefined || !pkceFits) return Response.json({ error: "invalid_grant" }, { status: 400 });
			codes.delete(form.get("code") ?? "");
			return Response.json({ access_token: "at-1", token_type: "Bearer", sub: issued.user });
		}
		return new Response("not found", { status: 404 });
	};
}

const asFetch =
	(as: Handler): typeof fetch =>
	(input, init) =>
		as(new Request(input, init));

/** The shop: one flow per browser, kept server-side under the __Host-flow cookie, as a real client would. */
function shopApp(config: Awaited<ReturnType<typeof loadConfiguration>>): Handler {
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
				const sub = await finishLogin(config, url, flowId === undefined ? undefined : flows.get(flowId));
				const id = `session-${++counter}`;
				sessions.set(id, sub);
				const headers = new Headers({ location: "/me" });
				headers.append("set-cookie", `__Host-session=${id}; ${attributes}`);
				return new Response(null, { status: 302, headers });
			} catch (error) {
				return new Response(error instanceof Error ? error.message : "refused", { status: 400 });
			}
		}
		if (url.pathname === "/me") {
			const sub = sessions.get(cookie(request, "__Host-session") ?? "");
			return sub === undefined ? new Response("anonymous", { status: 401 }) : new Response(sub);
		}
		return new Response("not found", { status: 404 });
	};
}

async function world(options: { requirePkce: boolean }): Promise<{ newBrowser: () => Browser }> {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const as = authorizationServer({ issuer: idp, requirePkce: options.requirePkce });
	const config = await loadConfiguration(new URL(idp), "shop-web", asFetch(as));
	const app = shopApp(config);
	return {
		newBrowser() {
			const browser = new Browser({ clock });
			browser.serve(shop, app);
			browser.serve(idp, as);
			return browser;
		},
	};
}

/** The attacker signs in as mallory, starts a login, and stops at the callback. Returns that URL. */
async function attackersCallback(browser: Browser, options: { stripPkce: boolean }): Promise<URL> {
	const signedIn = await browser.open(`${idp}/signin?user=mallory`);
	const toIdp = await signedIn.navigate(`${shop}/login`, { redirect: "manual" });
	const authorizeUrl = new URL(toIdp.response?.headers.get("location") ?? "");
	if (options.stripPkce) {
		authorizeUrl.searchParams.delete("code_challenge");
		authorizeUrl.searchParams.delete("code_challenge_method");
	}
	const toCallback = await toIdp.navigate(authorizeUrl, { redirect: "manual" });
	return new URL(toCallback.response?.headers.get("location") ?? "");
}

test("a user who starts a login and comes back is signed in", async () => {
	const browser = (await world({ requirePkce: true })).newBrowser();
	await browser.open(`${idp}/signin?user=alice`);
	const page = await browser.open(`${shop}/login`);
	assert.equal(await page.response?.text(), "alice");
});

test("the library refuses metadata that names another issuer", async () => {
	const lying = authorizationServer({ issuer: evilIdp, requirePkce: true });
	await assert.rejects(
		loadConfiguration(new URL(idp), "shop-web", asFetch(lying)),
		/issuer/,
		"RFC 8414 section 3.3: discovery must reject a different issuer",
	);
});

test("the library refuses a response whose iss is another server or missing", async () => {
	const { newBrowser } = await world({ requirePkce: true });
	const browser = newBrowser();
	await browser.open(`${idp}/signin?user=alice`);
	const url = await attackersCallback(browser, { stripPkce: false });
	const foreign = new URL(url);
	foreign.searchParams.set("iss", evilIdp);
	const missing = new URL(url);
	missing.searchParams.delete("iss");
	for (const callback of [foreign, missing]) {
		const page = await browser.open(callback);
		assert.equal(page.response?.status, 400, "RFC 9207 section 2.4: a response with the wrong or no iss must be refused");
	}
});

test("a callback from the attacker's login does not sign the victim in as the attacker", async () => {
	// This server still serves clients that send no PKCE, so the attacker's code carries no challenge.
	const { newBrowser } = await world({ requirePkce: false });
	const attacker = newBrowser();
	const victim = newBrowser();
	const callback = await attackersCallback(attacker, { stripPkce: true });

	await victim.open(callback);
	const me = await victim.open(`${shop}/me`);
	assert.notEqual(
		await me.response?.text(),
		"mallory",
		"login CSRF: the victim has no login in progress, so the callback must be refused instead of checked against its own URL (RFC 6749 section 10.12)",
	);
});

test("regression check: a code injected into a victim who is mid-login is refused by PKCE, which already holds as shipped", async () => {
	const { newBrowser } = await world({ requirePkce: true });
	const attacker = newBrowser();
	const victim = newBrowser();
	const callback = await attackersCallback(attacker, { stripPkce: false });

	await victim.open(`${idp}/signin?user=alice`);
	await victim.pageAt(`${shop}/`).navigate(`${shop}/login`, { redirect: "manual" });
	await victim.open(callback);
	const me = await victim.open(`${shop}/me`);
	assert.notEqual(
		await me.response?.text(),
		"mallory",
		"RFC 9700 section 4.5: the attacker's code is bound to the attacker's PKCE verifier and state",
	);
});
