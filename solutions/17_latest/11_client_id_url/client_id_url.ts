// With Client ID Metadata Documents, client_id is an https URL, and the
// authorization server fetches the client's metadata from it. The URL is
// the client's identity, so it is checked as the string the client sent.
// The WHATWG URL parser rewrites it first: "/apps/../admin" becomes
// "/admin", so a check on url.pathname never sees the dot segments, and a
// client claims one identity while its metadata is fetched from another
// path. draft-ietf-oauth-client-id-metadata-document-03 section 3: the URL
// "MUST NOT contain single-dot or double-dot path components", and "the
// Authorization Server MUST NOT normalize Client Identifier URLs".
//
//	/^https:\/\/[^/?#]*(\/[^?#]*)/.exec(raw)?.[1]; // the path as sent
//
// TODO:
//  1. Run the dot-segment check on the path taken from the raw string, not
//     on url.pathname. Count "%2e" as a dot, since fetch decodes it.

/** The client_id to use as the client's identity, or undefined when it is not a valid Client Identifier URL. */
export function clientIdUrl(raw: string, issuer: string): string | undefined {
	const url = URL.parse(raw);
	if (url === null || url.protocol !== "https:") return undefined;
	if (url.username !== "" || url.password !== "" || raw.includes("#")) return undefined;
	const path = /^https:\/\/[^/?#]*(\/[^?#]*)/i.exec(raw)?.[1];
	if (path === undefined || path === "/") return undefined;
	const segments = path.split("/").map((segment) => segment.toLowerCase().replaceAll("%2e", "."));
	if (segments.some((segment) => segment === "." || segment === "..")) return undefined;
	// Section 10.1: a client must not share an identifier with the server itself.
	if (raw === issuer) return undefined;
	return raw;
}
