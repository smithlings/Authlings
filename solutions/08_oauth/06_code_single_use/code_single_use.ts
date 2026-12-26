// An authorization code travels through the browser: it lands in history,
// logs and Referer headers. Making it good for one redemption only limits
// what a leaked copy is worth, and a second redemption is a sign that it
// leaked, so the tokens the first one bought are revoked too. RFC 6749
// section 4.1.2: "If an authorization code is used more than once, the
// authorization server MUST deny the request and SHOULD revoke (when
// possible) all tokens previously issued based on that authorization code."
//
//	if (issued.redeemed) { ... }
//
// TODO:
//  1. Mark a code redeemed the first time it buys a token.
//  2. On a second redemption, revoke every token it bought and answer
//     invalid_grant.
import { randomBytes } from "node:crypto";

export interface IssuedCode {
	clientId: string;
	sub: string;
	redeemed: boolean;
	accessTokens: string[];
}

export interface Store {
	codes: Map<string, IssuedCode>;
	activeTokens: Set<string>;
}

export type TokenResult = { access_token: string } | { error: "invalid_grant" };

export function redeem(store: Store, code: string, clientId: string): TokenResult {
	const issued = store.codes.get(code);
	if (issued === undefined || issued.clientId !== clientId) return { error: "invalid_grant" };
	if (issued.redeemed) {
		for (const token of issued.accessTokens) store.activeTokens.delete(token);
		return { error: "invalid_grant" };
	}
	issued.redeemed = true;
	const token = randomBytes(32).toString("base64url");
	issued.accessTokens.push(token);
	store.activeTokens.add(token);
	return { access_token: token };
}
