// Token introspection answers "is this token good, and for whom?". An
// endpoint that answers anyone lets an attacker scan guessed tokens and read
// the subject and scope behind every hit. RFC 7662 section 2.1: "To prevent
// token scanning attacks, the endpoint MUST also require some form of
// authorization to access this endpoint, such as client authentication". Here
// resource servers authenticate with HTTP Basic (RFC 6749 section 2.3.1).
//
//	authorization: Basic base64(id:secret)
//
// TODO:
//  1. Answer 401 with a WWW-Authenticate: Basic challenge unless the caller
//     sent the right resource server id and secret. safeEqual is there for
//     comparing the secret.
import { createHash, timingSafeEqual } from "node:crypto";

export type Handler = (request: Request) => Promise<Response>;

export interface TokenInfo {
	sub: string;
	scope: string;
}

export interface IntrospectionOptions {
	/** resource server id -> secret */
	credentials: ReadonlyMap<string, string>;
	tokens: ReadonlyMap<string, TokenInfo>;
}

export function safeEqual(a: string, b: string): boolean {
	return timingSafeEqual(createHash("sha256").update(a).digest(), createHash("sha256").update(b).digest());
}

function authenticated(request: Request, credentials: ReadonlyMap<string, string>): boolean {
	const header = request.headers.get("authorization") ?? "";
	if (!header.startsWith("Basic ")) return false;
	const decoded = Buffer.from(header.slice(6), "base64").toString("utf8");
	const colon = decoded.indexOf(":");
	if (colon < 0) return false;
	const secret = credentials.get(decodeURIComponent(decoded.slice(0, colon)));
	return secret !== undefined && safeEqual(secret, decodeURIComponent(decoded.slice(colon + 1)));
}

export function createIntrospection(options: IntrospectionOptions): Handler {
	return async (request) => {
		if (!authenticated(request, options.credentials)) {
			return new Response("unauthorized", { status: 401, headers: { "www-authenticate": 'Basic realm="introspection"' } });
		}
		const token = new URLSearchParams(await request.text()).get("token");
		const info = token === null ? undefined : options.tokens.get(token);
		return Response.json(info === undefined ? { active: false } : { active: true, ...info });
	};
}
