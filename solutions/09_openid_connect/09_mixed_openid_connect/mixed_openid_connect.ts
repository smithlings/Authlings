// A shop signs users in with an OpenID Provider. /login is written. /callback
// already checks state, iss and the ID token's signature (chapters 07 and 08) and
// uses each login once. Three things are still wrong:
//  - the claims: aud must be this client alone and the nonce must be this login's
//    (OpenID Connect Core 1.0 section 3.1.3.7);
//  - the account: a user is the iss and sub pair, and email "MUST NOT be used as
//    unique identifiers" (Core section 5.7, nOAuth);
//  - the session: a new random id in a __Host-session cookie that is Secure,
//    HttpOnly and SameSite=Lax (RFC 6265bis section 4.1.3), never the flow id.
//
//	expected.nonce   // the nonce /login stored for this browser
//
// TODO:
//  1. In acceptsClaims, refuse an aud that is not this client_id alone and a nonce
//     that is not expected.nonce.
//  2. In accountFor, find the account by issuer and sub, and create one if none.
//  3. Start the session with a new random id in a __Host-session cookie with
//     Path=/, Secure, HttpOnly and SameSite=Lax.
import { randomBytes, timingSafeEqual, type webcrypto } from "node:crypto";

export type Handler = (request: Request) => Promise<Response>;

export interface Account {
	id: string;
	issuer: string;
	sub: string;
	email: string;
}

export interface ClientOptions {
	clientId: string;
	/** The issuer this client sends users to. */
	issuer: string;
	authorizeEndpoint: string;
	tokenEndpoint: string;
	jwksUri: string;
	redirectUri: string;
	fetch: typeof fetch;
	now: () => number;
	accounts: Account[];
}

interface Flow {
	state: string;
	verifier: string;
	nonce: string;
}

interface Claims {
	iss?: unknown;
	sub?: unknown;
	aud?: unknown;
	exp?: unknown;
	nonce?: unknown;
	email?: unknown;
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
	return a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

/** The claims of an ID token whose signature was verified, or undefined. Only ES256 is accepted (RFC 8725 section 3.1). */
async function verifiedClaims(token: string, options: ClientOptions): Promise<Claims | undefined> {
	const [header, payload, signature, ...rest] = token.split(".");
	if (header === undefined || payload === undefined || signature === undefined || rest.length > 0) return undefined;
	try {
		const parsed: { alg?: unknown; kid?: unknown } = JSON.parse(Buffer.from(header, "base64url").toString("utf8"));
		if (parsed.alg !== "ES256") return undefined;
		const jwks: unknown = await (await options.fetch(options.jwksUri)).json();
		const keys = typeof jwks === "object" && jwks !== null && "keys" in jwks && Array.isArray(jwks.keys) ? jwks.keys : [];
		const jwk = keys.find((candidate: webcrypto.JsonWebKey & { kid?: string }) => candidate.kid === parsed.kid);
		if (jwk === undefined) return undefined;
		const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
		const signed = await crypto.subtle.verify(
			{ name: "ECDSA", hash: "SHA-256" },
			key,
			Buffer.from(signature, "base64url"),
			Buffer.from(`${header}.${payload}`),
		);
		return signed ? JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) : undefined;
	} catch {
		return undefined;
	}
}

interface Expected {
	issuer: string;
	clientId: string;
	/** The nonce stored for this login. */
	nonce: string;
	now: () => number;
}

function acceptsClaims(claims: Claims, expected: Expected): boolean {
	if (claims.iss !== expected.issuer) return false;
	if (typeof claims.exp !== "number" || claims.exp * 1000 <= expected.now()) return false;
	const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
	if (!audiences.includes(expected.clientId) || audiences.some((audience) => audience !== expected.clientId)) return false;
	return claims.nonce === expected.nonce;
}

function accountFor(accounts: Account[], claims: Claims): Account | undefined {
	if (typeof claims.iss !== "string" || typeof claims.sub !== "string" || typeof claims.email !== "string") return undefined;
	const known = accounts.find((account) => account.issuer === claims.iss && account.sub === claims.sub);
	if (known !== undefined) return known;
	const created = { id: `acct-${accounts.length + 1}`, issuer: claims.iss, sub: claims.sub, email: claims.email };
	accounts.push(created);
	return created;
}

export function createClient(options: ClientOptions): Handler {
	const flows = new Map<string, Flow>();
	const sessions = new Map<string, string>();
	const refused = (message: string): Response => new Response(message, { status: 400 });

	return async (request) => {
		const url = new URL(request.url);

		if (url.pathname === "/login") {
			const flowId = randomBytes(16).toString("base64url");
			const flow = {
				state: randomBytes(16).toString("base64url"),
				verifier: randomBytes(32).toString("base64url"),
				nonce: randomBytes(16).toString("base64url"),
			};
			flows.set(flowId, flow);
			const target = new URL(options.authorizeEndpoint);
			target.searchParams.set("response_type", "code");
			target.searchParams.set("client_id", options.clientId);
			target.searchParams.set("redirect_uri", options.redirectUri);
			target.searchParams.set("scope", "openid");
			target.searchParams.set("state", flow.state);
			target.searchParams.set("nonce", flow.nonce);
			target.searchParams.set("code_challenge", await s256(flow.verifier));
			target.searchParams.set("code_challenge_method", "S256");
			const headers = new Headers({ location: target.href });
			headers.append("set-cookie", `__Host-flow=${flowId}; Path=/; Secure; HttpOnly; SameSite=Lax`);
			return new Response(null, { status: 302, headers });
		}

		if (url.pathname === "/callback") {
			const flowId = readCookie(request, "__Host-flow");
			const flow = flows.get(flowId ?? "");
			if (flowId === undefined || flow === undefined) return refused("no login in progress");
			flows.delete(flowId);
			if (!sameString(url.searchParams.get("state") ?? "", flow.state)) return refused("state is not this login's");
			if (url.searchParams.get("iss") !== options.issuer) return refused("iss is not the issuer this login was sent to");
			const code = url.searchParams.get("code");
			if (code === null) return refused("missing code");

			const body = new URLSearchParams({
				grant_type: "authorization_code",
				code,
				client_id: options.clientId,
				redirect_uri: options.redirectUri,
				code_verifier: flow.verifier,
			});
			const response = await options.fetch(options.tokenEndpoint, { method: "POST", body });
			if (!response.ok) return refused("code refused");
			const token: unknown = await response.json();
			const idToken =
				typeof token === "object" && token !== null && "id_token" in token && typeof token.id_token === "string"
					? token.id_token
					: undefined;
			const claims = idToken === undefined ? undefined : await verifiedClaims(idToken, options);
			if (claims === undefined) return refused("ID token signature or algorithm refused");
			if (!acceptsClaims(claims, { issuer: options.issuer, clientId: options.clientId, nonce: flow.nonce, now: options.now }))
				return refused("ID token claims refused");
			const account = accountFor(options.accounts, claims);
			if (account === undefined) return refused("ID token has no usable iss, sub and email");

			const sessionId = randomBytes(16).toString("base64url");
			sessions.set(sessionId, account.id);
			const headers = new Headers({ location: "/me" });
			headers.append("set-cookie", `__Host-session=${sessionId}; Path=/; Secure; HttpOnly; SameSite=Lax`);
			return new Response(null, { status: 302, headers });
		}

		if (url.pathname === "/me") {
			const account = sessions.get(readCookie(request, "__Host-session") ?? "");
			return account === undefined ? new Response("anonymous", { status: 401 }) : new Response(account);
		}

		return new Response("not found", { status: 404 });
	};
}
