// An ID token may name several audiences. Containing this client is not enough:
// the other audiences are services the provider also issued the token to, and
// one of them can replay it here.
// Attack: a token issued to ["shop-web", "analytics-web"] is forwarded to
// shop-web by the analytics service, which holds the same token.
// OpenID Connect Core 1.0 section 3.1.3.7 (errata set 2): "The ID Token MUST be
// rejected if the ID Token does not list the Client as a valid audience, or if
// it contains additional audiences not trusted by the Client."
//
//	const trusted = new Set(["shop-web", "shop-api"]);
//	trusted.has(audience)
//
// TODO:
//  1. Refuse the token when any audience is not in expected.trustedAudiences.
//  2. Keep refusing a token that does not list expected.clientId.

export interface IdTokenClaims {
	aud: string | string[];
	/** Present only when an extension asks for it (OpenID Connect Core 1.0 section 2). */
	azp?: string;
}

export interface Expected {
	clientId: string;
	/** This client's id and the other audiences it has decided to share tokens with. */
	trustedAudiences: ReadonlySet<string>;
}

/** The claims of an ID token whose signature, iss and exp were already checked. */
export function acceptsAudience(claims: IdTokenClaims, expected: Expected): boolean {
	const audiences = typeof claims.aud === "string" ? [claims.aud] : claims.aud;
	return audiences.includes(expected.clientId) && audiences.every((audience) => expected.trustedAudiences.has(audience));
}
