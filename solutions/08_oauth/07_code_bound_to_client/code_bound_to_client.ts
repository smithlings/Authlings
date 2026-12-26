// A code is issued to one client for one redirect_uri, and only that client,
// naming that redirect_uri, may redeem it. Otherwise a client that
// intercepts another client's code (a malicious app on the same device, a
// leaked log) redeems it as its own. RFC 6749 section 4.1.3: the server must
// "ensure that the authorization code was issued to the authenticated
// confidential client, or if the client is public, ensure that the code was
// issued to "client_id" in the request", and the two redirect_uri "values
// MUST be identical". OAuth 2.1 (draft-ietf-oauth-v2-1-18) drops redirect_uri
// from the token request because PKCE binds the code instead.
//
//	{ grant_type: "authorization_code", code, client_id, redirect_uri }
//
// TODO:
//  1. Refuse the code with invalid_grant unless it was issued to clientId.
//     The redirect_uri check is already there.
import { randomBytes } from "node:crypto";

export interface IssuedCode {
	clientId: string;
	redirectUri: string;
	sub: string;
	redeemed: boolean;
}

export type TokenResult = { access_token: string; client_id: string; sub: string } | { error: "invalid_grant" };

export function redeem(codes: Map<string, IssuedCode>, code: string, clientId: string, redirectUri: string): TokenResult {
	const issued = codes.get(code);
	if (issued === undefined || issued.redeemed) return { error: "invalid_grant" };
	if (issued.clientId !== clientId) return { error: "invalid_grant" };
	if (issued.redirectUri !== redirectUri) return { error: "invalid_grant" };
	issued.redeemed = true;
	return { access_token: randomBytes(32).toString("base64url"), client_id: clientId, sub: issued.sub };
}
