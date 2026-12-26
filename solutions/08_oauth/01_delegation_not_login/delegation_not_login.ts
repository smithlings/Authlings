// An access token says a client may call an API for a user. It does not say
// that user is signing in to you: any app the user once granted access to
// holds a valid token for them. A backend that logs in "whoever this token
// works for" lets that app sign in as the user (RFC 6749 section 10.16,
// access token substitution). RFC 6749 section 10.16: "Any public client
// that makes the assumption that only the resource owner can present it with
// a valid access token for the resource is vulnerable to this type of
// attack." Introspection (RFC 7662 section 2.2) says who the token was for:
//
//	{ "active": true, "sub": "user-4711", "client_id": "quiz-app" }
//
// TODO:
//  1. Log the user in only when the token was issued to clientId.
export interface Introspection {
	active: boolean;
	sub?: string;
	client_id?: string;
}

export type Introspect = (token: string) => Promise<Introspection>;

export const clientId = "shop-mobile";

/** Returns the user to sign in, or undefined to refuse. */
export async function loginWithAccessToken(token: string, introspect: Introspect): Promise<string | undefined> {
	const info = await introspect(token);
	if (!info.active || info.sub === undefined) return undefined;
	if (info.client_id !== clientId) return undefined;
	return info.sub;
}
