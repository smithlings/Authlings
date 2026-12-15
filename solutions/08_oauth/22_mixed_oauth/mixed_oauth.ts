// A shop signs users in through an authorization server. /login is written
// (state and PKCE verifier from a CSPRNG, kept for this browser only). The
// /callback checks nothing yet. Every check in this chapter belongs here:
//  - state is this browser's (RFC 6749 section 10.12), compared in constant
//    time, and the login is used once;
//  - iss is the server the user was sent to (RFC 9207 section 2.4);
//  - the session gets a new random id at login, never the id the browser held
//    before (session fixation), in a __Host- cookie that is Secure, HttpOnly
//    and SameSite=Lax (RFC 6265bis section 4.1.3).
//
//	flows.get(flowId)  // { state, verifier, issuer } stored by /login
//
// TODO:
//  1. Refuse (400) a callback with no login in progress in this browser, or
//     whose state is not the stored one, before any request to the token endpoint.
//  2. Refuse a callback whose iss is missing or is not the stored issuer.
//  3. Forget the login once used, so a replay is refused.
//  4. Start the session with a new random id in a __Host-session cookie
//     (Path=/, Secure, HttpOnly, SameSite=Lax).
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export type Handler = (request: Request) => Promise<Response>;

export interface ClientOptions {
	clientId: string;
	/** The issuer this client sends users to. */
	issuer: string;
	authorizeEndpoint: string;
	tokenEndpoint: string;
	redirectUri: string;
	fetch: typeof fetch;
}

interface Flow {
	state: string;
	verifier: string;
	issuer: string;
}

function readCookie(request: Request, name: string): string | undefined {
	for (const part of (request.headers.get("cookie") ?? "").split("; ")) {
		const [key, ...rest] = part.split("=");
		if (key === name) return rest.join("=");
	}
	return undefined;
}

async function s256(verifier: string): Promise<string> {
	return Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");
}

function sameString(a: string, b: string): boolean {
	return timingSafeEqual(createHash("sha256").update(a).digest(), createHash("sha256").update(b).digest());
}

export function createClient(options: ClientOptions): Handler {
	const flows = new Map<string, Flow>();
	const sessions = new Map<string, string>();

	return async (request) => {
		const url = new URL(request.url);

		if (url.pathname === "/login") {
			const flowId = randomBytes(16).toString("base64url");
			const flow = {
				state: randomBytes(16).toString("base64url"),
				verifier: randomBytes(32).toString("base64url"),
				issuer: options.issuer,
			};
			flows.set(flowId, flow);
			const target = new URL(options.authorizeEndpoint);
			target.searchParams.set("response_type", "code");
			target.searchParams.set("client_id", options.clientId);
			target.searchParams.set("redirect_uri", options.redirectUri);
			target.searchParams.set("state", flow.state);
			target.searchParams.set("code_challenge", await s256(flow.verifier));
			target.searchParams.set("code_challenge_method", "S256");
			const headers = new Headers({ location: target.href });
			headers.append("set-cookie", `__Host-flow=${flowId}; Path=/; Secure; HttpOnly; SameSite=Lax`);
			return new Response(null, { status: 302, headers });
		}

		if (url.pathname === "/callback") {
			const flowId = readCookie(request, "__Host-flow");
			const flow = flows.get(flowId ?? "");
			const code = url.searchParams.get("code");
			const state = url.searchParams.get("state");
			if (flowId === undefined || flow === undefined || code === null || state === null)
				return new Response("no login in progress", { status: 400 });
			flows.delete(flowId);
			if (!sameString(state, flow.state)) return new Response("state does not match this browser", { status: 400 });
			if (url.searchParams.get("iss") !== flow.issuer) return new Response("iss is not the issuer of this login", { status: 400 });
			const body = new URLSearchParams({
				grant_type: "authorization_code",
				code,
				client_id: options.clientId,
				redirect_uri: options.redirectUri,
				code_verifier: flow.verifier,
			});
			const response = await options.fetch(options.tokenEndpoint, { method: "POST", body });
			if (!response.ok) return new Response("code refused", { status: 400 });
			const token: unknown = await response.json();
			const sub = typeof token === "object" && token !== null && "sub" in token && typeof token.sub === "string" ? token.sub : undefined;
			if (sub === undefined) return new Response("no sub", { status: 400 });
			const sessionId = randomBytes(32).toString("base64url");
			sessions.set(sessionId, sub);
			const headers = new Headers({ location: "/me" });
			headers.append("set-cookie", `__Host-session=${sessionId}; Path=/; Secure; HttpOnly; SameSite=Lax`);
			return new Response(null, { status: 302, headers });
		}

		if (url.pathname === "/me") {
			const sub = sessions.get(readCookie(request, "__Host-session") ?? "");
			return sub === undefined ? new Response("anonymous", { status: 401 }) : new Response(sub);
		}

		return new Response("not found", { status: 404 });
	};
}
