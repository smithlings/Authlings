// I AM NOT DONE

// A payments app that runs in the browser has to decide where its OAuth
// tokens live. Anything JavaScript can read, an XSS bug can read: the
// attacker's script takes the token, or asks for a new one. RFC 10017
// (OAuth 2.0 for Browser-Based Applications, BCP 212, August 2026) section
// 6.1 recommends a Backend For Frontend: a confidential client on the server
// that keeps the tokens, and talks to the browser with a session cookie.
// Section 6.1.3.2 on that cookie: "The BFF MUST enable the Secure flag",
// "MUST enable the HttpOnly flag", and "SHOULD enable the SameSite=Strict
// flag", Path "/", no Domain, and a name prefix (the RFC names __Host-Http-;
// this exercise uses __Host-, RFC 6265bis section 4.1.3). Section 6.3.4.1:
// "The most dangerous attack scenario is the acquisition and extraction of
// new tokens."
//
//	__Host-sid=...; Path=/; Secure; HttpOnly; SameSite=Strict
//
// TODO:
//  1. Choose the architecture and where the tokens live.
//  2. Set the attributes of the BFF's session cookie.
export type Architecture = "bff" | "token-mediating-backend" | "browser-only";
export type TokenHome = "server" | "javascript-memory" | "local-storage";

export interface SessionCookie {
	name: string;
	secure: boolean;
	httpOnly: boolean;
	sameSite: "Strict" | "Lax" | "None";
	path: string;
	domain: string | undefined;
}

export const architecture: Architecture = "browser-only";
export const tokenHome: TokenHome = "local-storage";
export const sessionCookie: SessionCookie = {
	name: "sid",
	secure: false,
	httpOnly: false,
	sameSite: "None",
	path: "/app",
	domain: "example.com",
};

export function setCookieHeader(cookie: SessionCookie, value: string): string {
	const parts = [`${cookie.name}=${value}`, `Path=${cookie.path}`, `SameSite=${cookie.sameSite}`];
	if (cookie.domain !== undefined) parts.push(`Domain=${cookie.domain}`);
	if (cookie.secure) parts.push("Secure");
	if (cookie.httpOnly) parts.push("HttpOnly");
	return parts.join("; ");
}
