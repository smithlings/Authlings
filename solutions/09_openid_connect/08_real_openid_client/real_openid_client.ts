// openid-client (Filip Skokan, panva) is what Node projects use for OpenID
// Connect. Given an expectedNonce it refuses an ID token with a different or
// missing nonce, another iss, an aud without the client_id, or an exp in the past
// (OpenID Connect Core 1.0 section 3.1.3.7). It leaves to the caller the check of
// extra audiences when azp names this client, the signature of an ID token from
// the token endpoint (TLS stands in unless enableNonRepudiationChecks is called),
// and which account a user is.
// Attack: nOAuth (Descope, 2023). Core section 5.7: "the only guaranteed unique
// identifier for a given End-User is the combination of the iss Claim and the sub
// Claim."
//
//	const claims = tokens.claims();   // iss, sub, email and the rest
//
// TODO:
//  1. In finishLogin, find the account by the ID token's iss and sub, never by
//     its email claim. Create one when there is none.
import * as client from "openid-client";

/** What the client keeps in the browser's session between startLogin and finishLogin. */
export interface Flow {
	state: string;
	codeVerifier: string;
	nonce: string;
}

export interface Account {
	id: string;
	issuer: string;
	sub: string;
	email: string;
}

export async function loadConfiguration(issuer: URL, clientId: string, fetchFn: typeof fetch): Promise<client.Configuration> {
	return client.discovery(issuer, clientId, undefined, client.None(), { [client.customFetch]: (url, options) => fetchFn(url, options) });
}

export async function startLogin(config: client.Configuration, redirectUri: string): Promise<{ location: URL; flow: Flow }> {
	const flow = { state: client.randomState(), codeVerifier: client.randomPKCECodeVerifier(), nonce: client.randomNonce() };
	const location = client.buildAuthorizationUrl(config, {
		redirect_uri: redirectUri,
		scope: "openid",
		state: flow.state,
		nonce: flow.nonce,
		code_challenge: await client.calculatePKCECodeChallenge(flow.codeVerifier),
		code_challenge_method: "S256",
	});
	return { location, flow };
}

/** Redeems the code in callbackUrl and returns the account of the user who signed in. Rejects when the response is not for this login. */
export async function finishLogin(
	config: client.Configuration,
	callbackUrl: URL,
	flow: Flow | undefined,
	accounts: Account[],
): Promise<Account> {
	if (flow === undefined) throw new Error("no login in progress in this browser");
	const tokens = await client.authorizationCodeGrant(config, callbackUrl, {
		expectedState: flow.state,
		pkceCodeVerifier: flow.codeVerifier,
		expectedNonce: flow.nonce,
		idTokenExpected: true,
	});
	const claims = tokens.claims();
	if (claims === undefined || typeof claims.email !== "string") throw new Error("the ID token has no email claim");
	const email = claims.email;
	const known = accounts.find((account) => account.issuer === claims.iss && account.sub === claims.sub);
	if (known !== undefined) return known;
	const created = { id: `acct-${accounts.length + 1}`, issuer: claims.iss, sub: claims.sub, email };
	accounts.push(created);
	return created;
}
