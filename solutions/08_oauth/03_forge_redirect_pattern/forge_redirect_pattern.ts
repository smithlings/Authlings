// An authorization server sends the code to the redirect_uri in the request,
// so it must check that URI against what the client registered. Servers that
// match by prefix or by a wildcard pattern let an attacker pick a URI that
// matches and still points at a host they own; the code then goes there
// (RFC 9700 section 4.1.1). RFC 9700 section 4.1.1: "a naive implementation
// on the authorization server might interpret the wildcard * as "any
// character" and not "any character valid for a domain name"." A URL parser
// shows where a URI really goes:
//
//	new URL("https://shop.example.com@attacker.invalid/").hostname  // "attacker.invalid"
//
// TODO:
//  1. Set forgedForPrefix to a URI that prefixMatches accepts for
//     registeredUri but whose host is outside shop.example.com.
//  2. Set forgedForWildcard to a URI that wildcardMatches accepts for
//     registeredPattern, with a host outside shop.example.com too.
export const registeredUri = "https://shop.example.com";
export const registeredPattern = "https://*.shop.example.com/*";

export function prefixMatches(registered: string, requested: string): boolean {
	return requested.startsWith(registered);
}

// Each * becomes ".*", so it matches slashes and dots as well as labels.
export function wildcardMatches(pattern: string, requested: string): boolean {
	const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replaceAll("*", ".*");
	return new RegExp(`^${escaped}$`).test(requested);
}

export const forgedForPrefix: string = "https://shop.example.com.attacker.invalid/callback";
export const forgedForWildcard: string = "https://attacker.invalid/.shop.example.com/";
