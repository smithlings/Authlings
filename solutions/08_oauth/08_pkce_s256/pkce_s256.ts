// PKCE ties a code to the client instance that asked for it. The client
// keeps a random code_verifier, sends only its hash in the authorization
// request, and shows the verifier when it redeems the code. Whoever steals
// the code from the redirect (a malicious app on the same device, a log) has
// no verifier, so the code is worth nothing to them (RFC 7636 section 1,
// authorization code interception). RFC 7636 section 4.2:
// "code_challenge = BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))".
//
//	const digest = await crypto.subtle.digest("SHA-256", bytes);  // ArrayBuffer
//	Buffer.from(digest).toString("base64url");                    // no padding
//
// TODO:
//  1. Make codeChallengeS256 return the S256 challenge for a verifier.
export async function codeChallengeS256(verifier: string): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
	return Buffer.from(digest).toString("base64url");
}

// RFC 7636 section 4.1: code-verifier = 43*128unreserved
export function isCodeVerifier(value: string): boolean {
	return /^[A-Za-z0-9\-._~]{43,128}$/.test(value);
}
