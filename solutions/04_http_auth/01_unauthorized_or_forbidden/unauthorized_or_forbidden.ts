// 401 and 403 answer different questions. 401 says "I do not know who you
// are": no credentials, or ones that failed. 403 says "I know who you are,
// and no". A 403 sent to an anonymous client tells it that logging in will
// not help; a 401 sent to a known user sends it back to a login that works.
//
// RFC 9110 section 11.6.1: "A server generating a 401 (Unauthorized)
// response MUST send a WWW-Authenticate header field containing at least
// one challenge." Section 11.4: a server with valid credentials "that are
// not adequate to gain access ought to respond with the 403 (Forbidden)
// status code".
//
//	new Response(null, { status: 401, headers: { "WWW-Authenticate": 'Basic realm="files"' } });
//
// TODO:
//  1. When the token is missing or unknown, answer 401 with the challenge
//     Bearer realm="reports". Keep 403 for a known user without the role.

export interface Account {
	readonly user: string;
	readonly roles: readonly string[];
}

export function createReportsApi(tokens: ReadonlyMap<string, Account>): (request: Request) => Promise<Response> {
	return async (request) => {
		const header = request.headers.get("Authorization");
		const token = header?.startsWith("Bearer ") ? header.slice("Bearer ".length) : undefined;
		const account = token === undefined ? undefined : tokens.get(token);
		if (account === undefined) {
			return new Response(null, { status: 401, headers: { "WWW-Authenticate": 'Bearer realm="reports"' } });
		}
		if (!account.roles.includes("finance")) {
			return new Response(null, { status: 403 });
		}
		return Response.json({ report: "q3-revenue", viewer: account.user });
	};
}
