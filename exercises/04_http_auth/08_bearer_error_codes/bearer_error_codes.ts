// I AM NOT DONE

// A Bearer challenge tells the client what to do next, and the error code is
// the instruction. A request with no credentials gets a bare challenge: the
// client only learns that authentication is needed. An error code on that
// 401 sends it looking for a fault it does not have. Each failure has its own
// status and code: malformed 400 invalid_request, bad token 401
// invalid_token, too little scope 403 insufficient_scope.
//
// RFC 6750 section 3.1: "If the request lacks any authentication information
// ... the resource server SHOULD NOT include an error code or other error
// information."
//
//	WWW-Authenticate: Bearer realm="example"
//	WWW-Authenticate: Bearer realm="example", error="invalid_token"
//
// TODO:
//  1. In the branch for a request with no Authorization header, send the
//     challenge Bearer realm="orders" with no error attribute.

import { parseBearer } from "./parse_bearer.ts";

export interface Grant {
	readonly user: string;
	readonly scopes: readonly string[];
}

const challenge = 'Bearer realm="orders"';

function refuse(status: number, extra: string): Response {
	return new Response(null, { status, headers: { "WWW-Authenticate": extra === "" ? challenge : `${challenge}, ${extra}` } });
}

export function createOrdersApi(grants: ReadonlyMap<string, Grant>): (request: Request) => Promise<Response> {
	return async (request) => {
		const value = request.headers.get("Authorization");
		if (value === null) {
			return refuse(401, 'error="invalid_token"');
		}
		const token = parseBearer(value);
		if (token === undefined) {
			return refuse(400, 'error="invalid_request"');
		}
		const grant = grants.get(token);
		if (grant === undefined) {
			return refuse(401, 'error="invalid_token"');
		}
		if (!grant.scopes.includes("orders:read")) {
			return refuse(403, 'error="insufficient_scope", scope="orders:read"');
		}
		return Response.json({ orders: ["PO-1042"], user: grant.user });
	};
}
