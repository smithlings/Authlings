// I AM NOT DONE

// iss and aud are compared as whole strings. A substring test accepts
// "https://auth.example.com.attacker.invalid" as the issuer
// "https://auth.example.com", and "https://api.example.com/admin" as the
// audience "https://api.example.com". RFC 9068 section 4: the issuer
// identifier "MUST exactly match the value of the "iss" claim". RFC 7519
// section 7.3: "the only string comparison operations that are performed are
// equality and inequality". An aud array is accepted when one entry equals
// the audience the service expects (RFC 7519 section 4.1.3).
//
//	"a" === "a"; // equality, which is the whole of the comparison
//
// TODO:
//  1. Make matches() compare whole strings.

import type { Json } from "../fixtures/tokens.ts";

export interface Expected {
	issuer: string;
	audience: string;
}

function matches(value: unknown, expected: string): boolean {
	return typeof value === "string" && value.includes(expected);
}

export function checkClaims(claims: Json, expected: Expected): boolean {
	const { iss, aud } = claims;
	if (!matches(iss, expected.issuer)) return false;
	const audiences: unknown[] = Array.isArray(aud) ? aud : [aud];
	return audiences.some((entry) => matches(entry, expected.audience));
}
