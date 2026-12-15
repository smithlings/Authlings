// A route that accepts both `Bearer` and `DPoP` tokens must still keep a
// bound token bound. Presented under `Bearer`, a DPoP-bound token needs no
// proof, so the attacker who stole it writes "Bearer" instead of "DPoP" and
// the whole chapter is skipped.
//
// Attack: downgrade. RFC 9449 section 7.2: "such a protected resource MUST
// reject a DPoP-bound access token received as a bearer token per
// [RFC6750]." The scheme name is case-insensitive (RFC 9110 section 11.1), so
// "bearer" and "BEARER" are the same attack.
//
//	authorization.split(" ")[0]?.toLowerCase()  // "bearer"
//
// TODO:
//  1. In checkScheme, refuse a token that has a cnf claim when it came
//     under the Bearer scheme.
type Json = Record<string, unknown>;

/** Throws unless this token may be used under the scheme in the Authorization header. */
export function checkScheme(authorization: string, tokenClaims: Json): void {
	const scheme = authorization.split(" ")[0]?.toLowerCase();
	if (scheme === "bearer") {
		if ("cnf" in tokenClaims) throw new Error("a sender-constrained access token was received as a bearer token");
		return;
	}
	if (scheme === "dpop") {
		const cnf = tokenClaims.cnf as Json | undefined;
		if (typeof cnf?.jkt !== "string") throw new Error("a token used under the DPoP scheme has no cnf.jkt");
		return;
	}
	throw new Error("unsupported authentication scheme");
}
