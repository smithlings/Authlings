// jose refuses much by default: alg none, a key of the wrong type, the jwk,
// jku and x5u headers, unknown crit, an all-zero ECDSA signature, and oct
// keys or private keys in a remote JWK Set. It does not know which issuer,
// audience and token type your service expects, and it accepts a token
// that has no exp. createRemoteJWKSet keeps keys for cacheMaxAge, which is
// 10 minutes unless set; Infinity keeps a key the issuer removed trusted
// until the process restarts. RFC 9068 section 4: the resource server
// "MUST verify that the "typ" header value is "at+jwt" or
// "application/at+jwt"", the issuer "MUST exactly match" iss, and "aud"
// must contain the server's own resource indicator.
//
//	jwtVerify(token, keys, { issuer: "https://auth.example.com", requiredClaims: ["exp"] });
//
// TODO:
//  1. In jwtVerify, require ES256, issuer https://auth.example.com, audience
//     https://api.example.com, typ at+jwt and an exp claim.
//  2. In createRemoteJWKSet, give cacheMaxAge a finite value of at most
//     10 minutes.

import { createRemoteJWKSet, customFetch, type FetchImplementation, type JWTPayload, jwtVerify } from "jose";

export const jwksUri = "https://auth.example.com/.well-known/jwks.json";

/** Returns the claims of an access token, or throws when jose or the options refuse it. */
export function createVerifier(fetchJwks: FetchImplementation, now: () => number): (token: string) => Promise<JWTPayload> {
	const keys = createRemoteJWKSet(new URL(jwksUri), { cacheMaxAge: 300_000, [customFetch]: fetchJwks });
	return async (token) => {
		const { payload } = await jwtVerify(token, keys, {
			currentDate: new Date(now()),
			algorithms: ["ES256"],
			issuer: "https://auth.example.com",
			audience: "https://api.example.com",
			typ: "at+jwt",
			requiredClaims: ["exp"],
		});
		return payload;
	};
}
