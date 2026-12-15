// An ID token is a statement to one client, and aud names that client. A
// client that does not look accepts a token the provider issued to someone else.
// Attack: ID token replay. A site the user signed in to forwards the ID token it
// received to another relying party, which signs the user in as that user.
// OpenID Connect Core 1.0 section 3.1.3.7: "The Client MUST validate that the
// aud (audience) Claim contains its client_id value registered at the Issuer
// identified by the iss (issuer) Claim as an audience."
//
//	"aud": "s6BhdRkqt3"              one audience, a string
//	"aud": ["s6BhdRkqt3", "other"]   or several, an array
//
// TODO:
//  1. Refuse an ID token whose aud does not contain expected.clientId, whether
//     aud is a string or an array.

export interface IdTokenClaims {
	iss: string;
	sub: string;
	aud: string | string[];
	/** Seconds since the epoch. */
	exp: number;
	iat: number;
}

export interface Expected {
	issuer: string;
	clientId: string;
}

/** The claims of an ID token whose signature was already verified. */
export function acceptsIdToken(claims: IdTokenClaims, expected: Expected, now: () => number): boolean {
	if (claims.iss !== expected.issuer) return false;
	const audiences = typeof claims.aud === "string" ? [claims.aud] : claims.aud;
	if (!audiences.includes(expected.clientId)) return false;
	if (claims.exp * 1000 <= now()) return false;
	return true;
}
