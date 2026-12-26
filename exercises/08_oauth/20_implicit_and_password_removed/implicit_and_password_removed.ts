// I AM NOT DONE

// Two grants of OAuth 2.0 are gone. The implicit grant returns the access
// token in the URL fragment, where history, scripts and extensions can read
// it, and it cannot be bound to the client that asked (RFC 9700 section
// 2.1.2). The password grant hands the client the user's password and does
// not work with two-factor authentication (RFC 9700 section 2.4: "MUST NOT
// be used"). draft-ietf-oauth-v2-1-18 section 10: "The Implicit grant
// (response_type=token) is omitted from this specification", and "The
// Resource Owner Password Credentials grant is omitted from this
// specification". A request for either gets the error codes of
// RFC 6749 sections 4.1.2.1 and 5.2.
//
//	error=unsupported_response_type   // on the redirect
//	{ "error": "unsupported_grant_type" }   // from the token endpoint
//
// TODO:
//  1. Remove the implicit branch from authorize.
//  2. Remove the password branch from token.
export function authorize(params: URLSearchParams): URL {
	const target = new URL(params.get("redirect_uri") ?? "");
	const state = params.get("state");
	if (state !== null) target.searchParams.set("state", state);
	const responseType = params.get("response_type");
	if (responseType === "code") {
		target.searchParams.set("code", "SplxlOBeZQQYbYS6WxSbIA");
	} else if (responseType === "token") {
		target.hash = new URLSearchParams({ access_token: "2YotnFZFEjr1zCsicMWpAA", token_type: "Bearer" }).toString();
	} else {
		target.searchParams.set("error", "unsupported_response_type");
	}
	return target;
}

export interface TokenResponse {
	status: number;
	body: Record<string, string>;
}

export function token(params: URLSearchParams): TokenResponse {
	const grantType = params.get("grant_type");
	if (grantType === "authorization_code") {
		return { status: 200, body: { access_token: "2YotnFZFEjr1zCsicMWpAA", token_type: "Bearer" } };
	}
	if (grantType === "password") {
		return { status: 200, body: { access_token: "2YotnFZFEjr1zCsicMWpAA", token_type: "Bearer" } };
	}
	return { status: 400, body: { error: "unsupported_grant_type" } };
}
