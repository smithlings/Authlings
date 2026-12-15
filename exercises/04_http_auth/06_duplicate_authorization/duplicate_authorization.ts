// I AM NOT DONE

// A request can carry two Authorization header lines, and the app sees them
// joined as one value: "Bearer a, Bearer b". A front end that checks one
// token while the app uses the other is header smuggling: the check and the
// use see different credentials. Read the whole value with the strict parser
// from 05 and refuse what does not parse, with 400 and no choice between them.
//
// RFC 9110 section 5.3: "a sender MUST NOT generate multiple field lines
// with the same name in a message", unless the field is a comma-separated
// list. Authorization is a single credentials value (section 11.6.2). RFC
// 6750 section 3.1: invalid_request is for a request "otherwise malformed",
// and the server SHOULD answer 400.
//
//	headers.append("Authorization", "Bearer a");
//	headers.append("Authorization", "Bearer b");
//	headers.get("Authorization"); // "Bearer a, Bearer b"
//
// TODO:
//  1. Pass the whole Authorization value to parseBearer. Do not cut it at a
//     comma first. The 400 branch below then refuses the joined value.

import { parseBearer } from "./parse_bearer.ts";

const challenge = 'Bearer realm="notes"';

export function createNotesApi(users: ReadonlyMap<string, string>): (request: Request) => Promise<Response> {
	return async (request) => {
		const value = request.headers.get("Authorization");
		if (value === null) {
			return new Response(null, { status: 401, headers: { "WWW-Authenticate": challenge } });
		}
		const token = parseBearer(value.split(",")[0]?.trim() ?? "");
		if (token === undefined) {
			return new Response(null, { status: 400, headers: { "WWW-Authenticate": `${challenge}, error="invalid_request"` } });
		}
		const user = users.get(token);
		if (user === undefined) {
			return new Response(null, { status: 401, headers: { "WWW-Authenticate": `${challenge}, error="invalid_token"` } });
		}
		return Response.json({ notes: ["standup at 9"], user });
	};
}
