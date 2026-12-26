// PKCE only binds a code if the token endpoint insists on it. A server that
// checks the verifier "when both are there" lets an attacker strip
// code_challenge from their own authorization request, then inject the
// unbound code into the victim's session; the victim's client sends its
// verifier, which nobody checks (RFC 9700 section 4.8.1, PKCE downgrade).
// RFC 9700 section 4.8.2: "the authorization server MUST ensure that if there
// was no code_challenge in the authorization request, a request to the token
// endpoint containing a code_verifier is rejected." And section 2.1.1: with a
// challenge, the server "MUST enforce the correct usage of code_verifier".
//
//	issued.codeChallenge === undefined  // the authorization request had none
//	verifier === null                   // the token request has none
//
// TODO:
//  1. With a challenge on the code, require a verifier that matches it.
//  2. Without one, refuse any token request that carries a verifier.
export interface IssuedCode {
	clientId: string;
	sub: string;
	codeChallenge?: string;
}

async function s256(verifier: string): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
	return Buffer.from(digest).toString("base64url");
}

/** Whether the token request's code_verifier (null when absent) fits the code. */
export async function verifierFits(issued: IssuedCode, verifier: string | null): Promise<boolean> {
	if (issued.codeChallenge === undefined) return verifier === null;
	if (verifier === null) return false;
	return (await s256(verifier)) === issued.codeChallenge;
}
