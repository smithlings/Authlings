// I AM NOT DONE

// Parse "Authorization: Bearer" by its grammar, over the whole value. A
// parser that takes "the second word" accepts "Bearer a b" as a and a gateway,
// a logger or a second service may read b: two layers, two tokens, one
// request. Refuse anything the grammar does not produce.
//
// RFC 6750 section 2.1:
//	b64token    = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="
//	credentials = "Bearer" 1*SP b64token
// The scheme is "a case-insensitive token" (RFC 9110 section 11.1), so
// "bearer" counts too. SP is a space; a tab is not one.
//
//	/^v(\d+)$/.exec("v12")?.[1]; // "12"; ^ and $ anchor the whole string
//
// TODO:
//  1. Return the token only when the whole value matches the grammar above,
//     with the scheme in any letter case. Otherwise return undefined.

export function parseBearer(value: string): string | undefined {
	const [scheme, token] = value.split(" ");
	return scheme === "Bearer" ? token : undefined;
}
