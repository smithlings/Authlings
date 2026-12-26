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

const trustDomainPattern = /^[a-z0-9._-]+$/;
const segmentPattern = /^[a-zA-Z0-9._-]+$/;

export function parseSpiffeId(id: string): SpiffeId | undefined {
	const prefix = "spiffe://";
	if (!id.startsWith(prefix)) return undefined;
	const rest = id.slice(prefix.length);
	const slash = rest.indexOf("/");
	const trustDomain = slash === -1 ? rest : rest.slice(0, slash);
	const path = slash === -1 ? "" : rest.slice(slash);
	if (!trustDomainPattern.test(trustDomain)) return undefined;
	if (path === "") return { trustDomain, path };
	const segments = path.slice(1).split("/");
	if (segments.some((segment) => !segmentPattern.test(segment) || segment === "." || segment === "..")) return undefined;
	return { trustDomain, path };
}
