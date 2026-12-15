// redirect.ts and callback.ts are each correct, and their tests pass. The
// hole is between them: state is made in /login, and must come back in
// /callback to the same browser. A client that cannot tell its own login from
// one an attacker started lets login CSRF through: the attacker begins a login
// with their account, stops before the callback, and sends that URL to the
// victim, who ends up signed in as the attacker. RFC 6749 section 10.12: "The
// client MUST implement CSRF protection for its redirection URI." The binding
// value "MUST contain a non-guessable value" and be tied to the user agent
// (RFC 9700 section 4.7.1).
//
//	headers.append("set-cookie", `__Host-oauth_state=${state}; Path=/; Secure; HttpOnly; SameSite=Lax`);
//	request.headers.get("cookie")  // what this browser sent back
//
// TODO:
//  1. In /login, make a new unguessable state, keep it in this browser's
//     __Host-oauth_state cookie, and send it in the authorization request.
//  2. In /callback, refuse (400) unless the state in the URL equals the
//     cookie, then clear the cookie.
import { randomBytes } from "node:crypto";
import { exchangeCode } from "./callback.ts";
import { authorizationUrl } from "./redirect.ts";

export type Handler = (request: Request) => Promise<Response>;

export interface ClientAppOptions {
	origin: string;
	clientId: string;
	authorizeEndpoint: string;
	tokenEndpoint: string;
	fetch: typeof fetch;
}

function readCookie(request: Request, name: string): string | undefined {
	for (const part of (request.headers.get("cookie") ?? "").split("; ")) {
		const [key, ...rest] = part.split("=");
		if (key === name) return rest.join("=");
	}
	return undefined;
}

export function createClientApp(options: ClientAppOptions): Handler {
	const redirectUri = `${options.origin}/callback`;
	const sessions = new Map<string, string>();

	return async (request) => {
		const url = new URL(request.url);

		if (url.pathname === "/login") {
			const state = randomBytes(32).toString("base64url");
			const target = authorizationUrl({
				authorizeEndpoint: options.authorizeEndpoint,
				clientId: options.clientId,
				redirectUri,
				state,
			});
			const headers = new Headers({ location: target.href });
			headers.append("set-cookie", `__Host-oauth_state=${state}; Path=/; Secure; HttpOnly; SameSite=Lax`);
			return new Response(null, { status: 302, headers });
		}

		if (url.pathname === "/callback") {
			const code = url.searchParams.get("code");
			const state = url.searchParams.get("state");
			const expected = readCookie(request, "__Host-oauth_state");
			if (state === null || expected === undefined || state !== expected)
				return new Response("state does not match this browser", { status: 400 });
			if (code === null) return new Response("missing code", { status: 400 });
			const sub = await exchangeCode(options.fetch, {
				tokenEndpoint: options.tokenEndpoint,
				clientId: options.clientId,
				redirectUri,
				code,
			});
			if (sub === undefined) return new Response("code refused", { status: 400 });
			const id = randomBytes(32).toString("base64url");
			sessions.set(id, sub);
			const headers = new Headers({ location: "/me" });
			headers.append("set-cookie", "__Host-oauth_state=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
			headers.append("set-cookie", `__Host-session=${id}; Path=/; Secure; HttpOnly; SameSite=Lax`);
			return new Response(null, { status: 302, headers });
		}

		if (url.pathname === "/me") {
			const sub = sessions.get(readCookie(request, "__Host-session") ?? "");
			return sub === undefined ? new Response("anonymous", { status: 401 }) : new Response(sub);
		}

		return new Response("not found", { status: 404 });
	};
}
