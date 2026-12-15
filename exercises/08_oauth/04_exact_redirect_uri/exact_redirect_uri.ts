// I AM NOT DONE

// The redirect_uri decides where the code goes, so the authorization server
// compares it to the registered URIs as plain strings. Parsing and
// normalizing first (lower-casing the host, resolving "..", accepting a
// longer path) widens what matches, and every widening is a place a code can
// leak (RFC 9700 section 4.1.1). RFC 9700 section 4.1.3: "the authorization
// server MUST ensure that the two URIs are equal; see Section 6.2.1 of
// [RFC3986], Simple String Comparison". The one exception, a variable port
// on a loopback URI for native apps (RFC 8252 section 7.3), is not needed
// here.
//
//	["https://a.example.com/cb"].includes("https://a.example.com/cb/")  // false
//
// TODO:
//  1. Accept requested only when it is equal, character for character, to
//     one of the client's registered redirect URIs.
export interface Client {
	client_id: string;
	redirect_uris: readonly string[];
}

export function isRegisteredRedirectUri(client: Client, requested: string): boolean {
	if (!URL.canParse(requested)) return false;
	const url = new URL(requested);
	return client.redirect_uris.some((registered) => {
		const expected = new URL(registered);
		return url.origin === expected.origin && url.pathname.startsWith(expected.pathname);
	});
}
