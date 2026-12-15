// A client learns an authorization server's endpoints from its metadata, and
// later checks iss values against the metadata's issuer. An attacker's
// server can publish a document whose issuer names the legitimate server, with
// its own endpoints and keys; a client that keeps that document takes the
// attacker for the legitimate server (RFC 8414 section 6.2, impersonation).
// RFC 8414 section 3.3: "The "issuer" value returned MUST be identical to the
// authorization server's issuer identifier value into which the well-known
// URI string was inserted to create the URL used to retrieve the metadata. If
// these values are not identical, the data contained in the response MUST NOT
// be used." OpenID Connect Discovery 1.0 section 4.3 has the same rule.
//
//	"https://id.example.com" === "https://id.example.com/"  // false, and that is right
//
// TODO:
//  1. Throw unless metadata.issuer is identical to the issuer you fetched.
export type Handler = (request: Request) => Promise<Response>;

export interface Metadata {
	issuer: string;
	authorization_endpoint: string;
	token_endpoint: string;
}

// RFC 8414 section 3.1 inserts the well-known path between host and path.
export function metadataUrl(issuer: string): string {
	const url = new URL(issuer);
	const path = url.pathname === "/" ? "" : url.pathname;
	return `${url.origin}/.well-known/oauth-authorization-server${path}`;
}

export async function loadMetadata(issuer: string, fetch: Handler): Promise<Metadata> {
	const response = await fetch(new Request(metadataUrl(issuer)));
	if (!response.ok) throw new Error(`metadata request failed with ${response.status}`);
	const metadata = (await response.json()) as Metadata;
	if (metadata.issuer !== issuer) throw new Error(`metadata issuer ${metadata.issuer} is not ${issuer}`);
	return metadata;
}
