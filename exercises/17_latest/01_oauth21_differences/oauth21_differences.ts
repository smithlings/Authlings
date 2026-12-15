// I AM NOT DONE

// OAuth 2.1 (draft-ietf-oauth-v2-1-18) folds RFC 6749, RFC 6750, PKCE and
// the security BCP (RFC 9700) into one document and drops what those later
// documents found unsafe. Each row below stops an attack: tokens leaking
// from the URL fragment, apps that collect passwords, stolen codes redeemed
// by someone else, codes sent to a lookalike redirect, tokens copied out of
// server logs. Section 10: "The Implicit grant (response_type=token) is
// omitted from this specification".
//
//	const rules: Oauth21Rules = { ...oauth21, pkce: "optional" }; // RFC 6749 era
//
// TODO:
//  1. Change each value from its RFC 6749 answer to the OAuth 2.1 -18
//     answer. Section 10 lists them, and each test names the section that
//     says why.

export interface Oauth21Rules {
	responseTypes: readonly ("code" | "token")[];
	grantTypes: readonly ("authorization_code" | "password" | "client_credentials" | "refresh_token")[];
	pkce: "optional" | "required";
	codeChallengeMethods: readonly ("plain" | "S256")[];
	missingCodeChallengeMethod: "means plain" | "is an error";
	redirectUriMatch: "prefix" | "exact string";
	redirectUriInTokenRequest: "required" | "not sent";
	bearerTokenInQuery: "accepted" | "ignored";
	accessTokenSyntax: "any visible ASCII" | "token68";
	publicClientRefreshTokens: "reusable" | "sender-constrained or rotated";
}

export const oauth21: Oauth21Rules = {
	responseTypes: ["code", "token"],
	grantTypes: ["authorization_code", "password", "client_credentials", "refresh_token"],
	pkce: "optional",
	codeChallengeMethods: ["plain", "S256"],
	missingCodeChallengeMethod: "means plain",
	redirectUriMatch: "prefix",
	redirectUriInTokenRequest: "required",
	bearerTokenInQuery: "accepted",
	accessTokenSyntax: "any visible ASCII",
	publicClientRefreshTokens: "reusable",
};
