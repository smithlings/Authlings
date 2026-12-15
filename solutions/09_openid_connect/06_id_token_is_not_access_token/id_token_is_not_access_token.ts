// An ID token is addressed to the client and an access token to the API. Both
// are JWTs from the same issuer, signed with the same keys, so an API that only
// checks signature, iss and exp takes an ID token as a bearer token.
// Attack: a client that holds a user's ID token calls the API with it. Here the
// API's audience is the client_id of the shop that serves it, so aud matches too.
// RFC 9068 section 4: "The resource server MUST verify that the "typ" header
// value is "at+jwt" or "application/at+jwt" and reject tokens carrying any other
// value."
//
//	{"alg":"ES256","typ":"at+jwt","kid":"op-key-1"}    a JWT access token header
//	{"alg":"ES256","typ":"JWT","kid":"op-key-1"}       an ID token header
//
// TODO:
//  1. Answer 401 to a token whose typ header is not at+jwt or application/at+jwt.

export interface ResourceServer {
	issuer: string;
	/** What this API calls itself in aud. */
	audience: string;
	publicKey: CryptoKey;
}

interface Header {
	alg?: unknown;
	typ?: unknown;
}

interface Claims {
	iss?: unknown;
	sub?: unknown;
	aud?: unknown;
	exp?: unknown;
}

const unauthorized = (): Response =>
	new Response("unauthorized", { status: 401, headers: { "www-authenticate": 'Bearer error="invalid_token"' } });

function parts(token: string): { header: Header; claims: Claims; signingInput: string; signature: Buffer<ArrayBuffer> } | undefined {
	const segments = token.split(".");
	const [header, claims, signature] = segments;
	if (segments.length !== 3 || header === undefined || claims === undefined || signature === undefined) return undefined;
	try {
		return {
			header: JSON.parse(Buffer.from(header, "base64url").toString("utf8")),
			claims: JSON.parse(Buffer.from(claims, "base64url").toString("utf8")),
			signingInput: `${header}.${claims}`,
			signature: Buffer.from(signature, "base64url"),
		};
	} catch {
		return undefined;
	}
}

/** GET /me: answers with the token's sub when the bearer token is valid for this API. */
export async function me(request: Request, server: ResourceServer, now: () => number): Promise<Response> {
	const bearer = /^Bearer (\S+)$/.exec(request.headers.get("authorization") ?? "")?.[1];
	const token = bearer === undefined ? undefined : parts(bearer);
	if (token === undefined) return unauthorized();
	if (token.header.alg !== "ES256") return unauthorized();
	if (token.header.typ !== "at+jwt" && token.header.typ !== "application/at+jwt") return unauthorized();
	const signed = await crypto.subtle.verify(
		{ name: "ECDSA", hash: "SHA-256" },
		server.publicKey,
		token.signature,
		Buffer.from(token.signingInput),
	);
	if (!signed) return unauthorized();
	const { iss, sub, aud, exp } = token.claims;
	if (iss !== server.issuer || typeof sub !== "string") return unauthorized();
	const audiences = Array.isArray(aud) ? aud : [aud];
	if (!audiences.includes(server.audience)) return unauthorized();
	if (typeof exp !== "number" || exp * 1000 <= now()) return unauthorized();
	return new Response(sub);
}
