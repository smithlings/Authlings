// I AM NOT DONE

// A protected API needs every rule of this chapter at once. Read the whole
// Authorization value with the strict parser (05), because two header lines
// reach the app joined by a comma (06, RFC 9110 section 5.3). Take the token
// from the header only (07, RFC 9700 section 4.3.2). Answer with the right
// challenge: a bare 401 with no credentials, one refusal for every bad token
// (10), and 403 insufficient_scope for a known token without the scope (08,
// RFC 6750 section 3.1: "The resource server SHOULD respond with the HTTP
// 403 (Forbidden) status code").
//
//	headers.get("Authorization"); // "Bearer a, Bearer b" after two lines
//
// TODO:
//  1. Pass the whole Authorization value to parseBearer, with no cut at a
//     comma.
//  2. Take the token from the header only, never from ?access_token=.
//  3. A known token without the scope gets 403 insufficient_scope with
//     scope="projects:read" instead of the 401 refusal.

import crypto from "node:crypto";
import { parseBearer } from "./parse_bearer.ts";

export interface Grant {
	readonly user: string;
	readonly scopes: readonly string[];
}

const challenge = 'Bearer realm="projects"';

function sha256Hex(token: string): string {
	return crypto.createHash("sha256").update(token).digest("hex");
}

// grants is keyed by the SHA-256 of each token, so the server stores no
// usable token and a lookup leaks nothing about the token's own bytes.
export function createProjectsApi(grants: ReadonlyMap<string, Grant>): (request: Request) => Promise<Response> {
	return async (request) => {
		const value = request.headers.get("Authorization");
		const url = new URL(request.url);
		const fromHeader = value === null ? undefined : parseBearer((value.split(",")[0] ?? "").trim());
		if (value !== null && fromHeader === undefined) {
			return new Response(null, { status: 400, headers: { "WWW-Authenticate": `${challenge}, error="invalid_request"` } });
		}
		const token = fromHeader ?? url.searchParams.get("access_token") ?? undefined;
		if (token === undefined) {
			return new Response(null, { status: 401, headers: { "WWW-Authenticate": challenge } });
		}
		const grant = grants.get(sha256Hex(token));
		if (grant === undefined) {
			return new Response(null, { status: 401, headers: { "WWW-Authenticate": `${challenge}, error="invalid_token"` } });
		}
		if (!grant.scopes.includes("projects:read")) {
			return new Response(null, { status: 401, headers: { "WWW-Authenticate": `${challenge}, error="invalid_token"` } });
		}
		return Response.json({ projects: ["apollo"], user: grant.user });
	};
}
