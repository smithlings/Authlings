// The provider tells a client to end a session by POSTing a logout token to
// the client's back-channel logout URI. A logout token is a JWT like an ID
// token, from the same issuer and for the same audience, so the endpoint has to
// check that the token says "logout".
// Attack: cross-JWT confusion (Back-Channel Logout 1.0 section 4.1). An ID token
// sent to the endpoint signs the user out, and a logout token with a nonce
// could pass as an ID token in a forged authentication response.
// Back-Channel Logout 1.0 section 2.6: "Verify that the Logout Token contains an
// events Claim whose value is JSON object containing the member name
// http://schemas.openid.net/event/backchannel-logout." and "Verify that the
// Logout Token does not contain a nonce Claim."
//
//	"events": { "http://schemas.openid.net/event/backchannel-logout": {} }
//
// TODO:
//  1. Refuse a token whose events claim lacks the back-channel logout member.
//  2. Refuse a token that has a nonce claim.

export interface Session {
	id: string;
	issuer: string;
	sub: string;
	sid: string;
}

export interface RelyingParty {
	issuer: string;
	clientId: string;
	publicKey: CryptoKey;
	/** Sessions at this client. A logout removes the ones the token names. */
	sessions: Session[];
}

interface LogoutClaims {
	iss?: unknown;
	sub?: unknown;
	aud?: unknown;
	iat?: unknown;
	exp?: unknown;
	sid?: unknown;
	events?: unknown;
	nonce?: unknown;
}

const failed = (): Response => Response.json({ error: "invalid_request" }, { status: 400, headers: { "cache-control": "no-store" } });

async function verified(token: string, publicKey: CryptoKey): Promise<LogoutClaims | undefined> {
	const [header, payload, signature, ...rest] = token.split(".");
	if (header === undefined || payload === undefined || signature === undefined || rest.length > 0) return undefined;
	try {
		const alg: unknown = JSON.parse(Buffer.from(header, "base64url").toString("utf8")).alg;
		if (alg !== "ES256") return undefined;
		const signed = await crypto.subtle.verify(
			{ name: "ECDSA", hash: "SHA-256" },
			publicKey,
			Buffer.from(signature, "base64url"),
			Buffer.from(`${header}.${payload}`),
		);
		return signed ? JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) : undefined;
	} catch {
		return undefined;
	}
}

function isLogoutToken(claims: LogoutClaims): boolean {
	const events = claims.events;
	if (typeof events !== "object" || events === null || !("http://schemas.openid.net/event/backchannel-logout" in events)) return false;
	if (claims.nonce !== undefined) return false;
	return claims.sub !== undefined || claims.sid !== undefined;
}

/** POST /backchannel_logout: ends the sessions that a valid logout token names. */
export async function backchannelLogout(request: Request, rp: RelyingParty, now: () => number): Promise<Response> {
	const token = new URLSearchParams(await request.text()).get("logout_token");
	const claims = token === null ? undefined : await verified(token, rp.publicKey);
	if (claims === undefined) return failed();
	const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
	if (claims.iss !== rp.issuer || !audiences.includes(rp.clientId)) return failed();
	if (typeof claims.iat !== "number" || typeof claims.exp !== "number" || claims.exp * 1000 <= now()) return failed();
	if (!isLogoutToken(claims)) return failed();

	const ended = (session: Session): boolean =>
		session.issuer === claims.iss && (typeof claims.sid === "string" ? session.sid === claims.sid : session.sub === claims.sub);
	rp.sessions = rp.sessions.filter((session) => !ended(session));
	return new Response(null, { status: 200, headers: { "cache-control": "no-store" } });
}
