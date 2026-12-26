// I AM NOT DONE

// A SPIFFE ID is a URI with a stricter grammar than a URL parser applies.
// WHATWG URL resolves "/ns/dev/../payments" to "/ns/payments" and splits
// off a query, a port or userinfo without complaint, so one string can map
// to another identity than the one in the certificate. SPIFFE-ID section 2.2: the path "MUST NOT include segments
// that are empty or are relative path modifiers (i.e. `.`, `..`)"; section
// 2: a SPIFFE ID "MUST NOT include a query or fragment component".
//
//	"/ns/a".split("/")  // ["", "ns", "a"]
//
// TODO:
//  1. Parse the string yourself. Accept spiffe://<trust domain><path> only.
//  2. Trust domain: one or more of [a-z0-9._-], so no userinfo, port,
//     uppercase or percent-encoding (section 2.1).
//  3. Path: empty, or "/" followed by segments of [a-zA-Z0-9._-] with no
//     empty segment, no "." or ".." segment and no trailing "/" (section 2.2).
export interface SpiffeId {
	trustDomain: string;
	path: string;
}

export function parseSpiffeId(id: string): SpiffeId | undefined {
	let url: URL;
	try {
		url = new URL(id);
	} catch {
		return undefined;
	}
	if (url.protocol !== "spiffe:") return undefined;
	return { trustDomain: url.hostname, path: url.pathname };
}
