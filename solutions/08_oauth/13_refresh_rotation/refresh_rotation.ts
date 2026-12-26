// A refresh token for a public client is sender-unconstrained, so a stolen
// copy works as well as the original. Rotation makes every refresh token
// single use, and then a second use is evidence of theft: either the thief or
// the real client is presenting an old token. RFC 9700 section 4.14.2: "If a
// refresh token is compromised and subsequently used by both the attacker and
// the legitimate client, one of them will present an invalidated refresh
// token, which will inform the authorization server of the breach." The
// server then revokes the active refresh token. Both parties are cut off, and
// the user signs in again.
//
//	current.family  // every token descended from one authorization shares it
//
// TODO:
//  1. When a token that was already used is presented, revoke its whole
//     family, so the newest token fails too.
//  2. Leave other families alone.
import { randomBytes } from "node:crypto";

export interface RefreshToken {
	family: string;
	used: boolean;
}

export interface Store {
	tokens: Map<string, RefreshToken>;
	revokedFamilies: Set<string>;
}

export type RotateResult = { refresh_token: string } | { error: "invalid_grant" };

export function rotate(store: Store, presented: string): RotateResult {
	const current = store.tokens.get(presented);
	if (current === undefined || store.revokedFamilies.has(current.family)) return { error: "invalid_grant" };
	if (current.used) {
		store.revokedFamilies.add(current.family);
		return { error: "invalid_grant" };
	}
	current.used = true;
	const next = randomBytes(32).toString("base64url");
	store.tokens.set(next, { family: current.family, used: false });
	return { refresh_token: next };
}
