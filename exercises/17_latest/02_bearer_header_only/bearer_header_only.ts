// I AM NOT DONE

// A resource server reads the access token from the Authorization header,
// or from a form body when the client cannot set headers, and never from
// the URL. URLs end up in server logs, browser history and Referer headers,
// where whoever reads them can replay the token. OAuth 2.1 (draft -18)
// section 5.1: "resource servers MUST ignore access tokens in a URI query
// parameter", and clients "MUST NOT use more than one method" per request.
// Section 1.4 limits tokens to token68 so every token fits in a header.
//
//	new URL(request.url).searchParams.get("state"); // fine for state, wrong for tokens
//
// TODO:
//  1. Stop reading access_token from the query string. A request whose
//     only token is in the URL has no token.

const TOKEN68 = /^[A-Za-z0-9\-._~+/]+=*$/;

function isForm(request: Request): boolean {
	const type = request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
	return request.method !== "GET" && type === "application/x-www-form-urlencoded";
}

/** The request's access token, or undefined when it has none, a malformed one, or more than one. */
export async function bearerToken(request: Request): Promise<string | undefined> {
	const found: string[] = [];
	const header = request.headers.get("authorization");
	if (header !== null) {
		// The scheme name is case-insensitive (section 5.1.1, RFC 9110 section 11.1).
		const match = /^bearer +(\S+)$/i.exec(header);
		if (match?.[1] === undefined) return undefined;
		found.push(match[1]);
	}
	if (isForm(request)) {
		const fromBody = new URLSearchParams(await request.clone().text()).get("access_token");
		if (fromBody !== null) found.push(fromBody);
	}
	const fromQuery = new URL(request.url).searchParams.get("access_token");
	if (fromQuery !== null) found.push(fromQuery);
	const [token, ...more] = found;
	if (token === undefined || more.length > 0) return undefined;
	return TOKEN68.test(token) ? token : undefined;
}
