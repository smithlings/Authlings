// The nonce ties an ID token to the browser session that asked for it. The
// client sends a fresh nonce in the authentication request and the provider
// copies it into the ID token.
// Attack: authorization code injection (RFC 9700 section 4.5). The attacker
// sends the victim's browser a callback with the attacker's own code, and the ID
// token it redeems carries the attacker's identity and the attacker's nonce.
// RFC 9700 section 4.5.3.2: the client "MUST validate the nonce in the ID Token
// obtained from the token endpoint".
// OpenID Connect Core 1.0 section 3.1.3.7: "a nonce Claim MUST be present and
// its value checked to verify that it is the same value as the one that was
// sent in the Authentication Request."
//
//	session.nonce   // what this browser sent
//	claims.nonce    // what the ID token carries; may be missing
//
// TODO:
//  1. Accept the ID token only when its nonce is the one stored in the session.
//  2. Refuse it when the session has no nonce, which means no login is in
//     progress.
import { randomBytes } from "node:crypto";

/** Server-side state for one browser. */
export interface Session {
	nonce?: string;
}

export interface IdTokenClaims {
	sub: string;
	nonce?: string;
}

/** Stores a new nonce in the session and returns it for the authentication request. */
export function beginLogin(session: Session): string {
	session.nonce = randomBytes(16).toString("base64url");
	return session.nonce;
}

/** Returns the subject to sign in, or undefined when the ID token is not for this login. */
export function completeLogin(session: Session, claims: IdTokenClaims): string | undefined {
	if (session.nonce === undefined || claims.nonce !== session.nonce) return undefined;
	delete session.nonce;
	return claims.sub;
}
