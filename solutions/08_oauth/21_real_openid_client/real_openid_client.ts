// openid-client (Filip Skokan, panva) is what Node projects use for OAuth 2.0
// and OpenID Connect clients. It refuses metadata whose issuer is not the one
// you asked for (RFC 8414 section 3.3), and it refuses a response whose iss
// is not that issuer (RFC 9207 section 2.4). It does not decide what state and
// PKCE verifier to expect: it compares the response with what you pass in
// checks, and with no expectedState it expects no state at all. Keeping them
// per browser is the caller's job (RFC 6749 section 10.12). Checks built from
// the callback URL itself, which is what the attacker sends, always agree.
//
//	client.authorizationCodeGrant(config, callbackUrl, { expectedState, pkceCodeVerifier })
//
// TODO:
//  1. In finishLogin, refuse when this browser has no login in progress.
//  2. Take expectedState and pkceCodeVerifier from the flow stored in this
//     browser's session, never from the callback URL.
import * as client from "openid-client";

/** What the client keeps in the browser's session between startLogin and finishLogin. */
export interface Flow {
	state: string;
	codeVerifier: string;
}

export async function loadConfiguration(issuer: URL, clientId: string, fetchFn: typeof fetch): Promise<client.Configuration> {
	return client.discovery(issuer, clientId, undefined, client.None(), { [client.customFetch]: (url, options) => fetchFn(url, options) });
}

export async function startLogin(config: client.Configuration, redirectUri: string): Promise<{ location: URL; flow: Flow }> {
	const flow = { state: client.randomState(), codeVerifier: client.randomPKCECodeVerifier() };
	const location = client.buildAuthorizationUrl(config, {
		redirect_uri: redirectUri,
		state: flow.state,
		code_challenge: await client.calculatePKCECodeChallenge(flow.codeVerifier),
		code_challenge_method: "S256",
	});
	return { location, flow };
}

/** Redeems the code in callbackUrl and returns the subject. Rejects when the response is not for this login. */
export async function finishLogin(config: client.Configuration, callbackUrl: URL, flow: Flow | undefined): Promise<string> {
	if (flow === undefined) throw new Error("no login in progress in this browser");
	const tokens = await client.authorizationCodeGrant(config, callbackUrl, {
		expectedState: flow.state,
		pkceCodeVerifier: flow.codeVerifier,
	});
	const sub = tokens.sub;
	if (typeof sub !== "string") throw new Error("the token response has no sub");
	return sub;
}
