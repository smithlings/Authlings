// I AM NOT DONE

// Take the access token from the Authorization header and nowhere else. A
// token in a URL is written to server and proxy logs, kept in browser
// history and sent in the Referer header to the next site, so anyone who
// reads those logs holds a working credential. A server that accepts
// ?access_token= keeps that practice alive.
//
// RFC 9700 section 4.3.2: "Clients MUST NOT pass access tokens in a URI
// query parameter in the way described in Section 2.3 of [RFC6750]."
// RFC 6750 section 5.3: "Bearer tokens SHOULD NOT be passed in page URLs".
//
//	new URL(request.url).searchParams.get("page"); // string or null
//
// TODO:
//  1. Use only the token from the Authorization header. A request that
//     carries the token in the query string and no header gets the same 401
//     challenge as a request with no credentials.

import { parseBearer } from "./parse_bearer.ts";

const challenge = 'Bearer realm="photos"';

export function createPhotosApi(users: ReadonlyMap<string, string>): (request: Request) => Promise<Response> {
	return async (request) => {
		const value = request.headers.get("Authorization");
		const fromHeader = value === null ? undefined : parseBearer(value);
		if (value !== null && fromHeader === undefined) {
			return new Response(null, { status: 400, headers: { "WWW-Authenticate": `${challenge}, error="invalid_request"` } });
		}
		const token = fromHeader ?? new URL(request.url).searchParams.get("access_token") ?? undefined;
		if (token === undefined) {
			return new Response(null, { status: 401, headers: { "WWW-Authenticate": challenge } });
		}
		const user = users.get(token);
		if (user === undefined) {
			return new Response(null, { status: 401, headers: { "WWW-Authenticate": `${challenge}, error="invalid_token"` } });
		}
		return Response.json({ albums: ["lisbon-2026"], user });
	};
}
