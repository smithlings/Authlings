import assert from "node:assert/strict";
import { test } from "node:test";
import { oauth21 } from "./oauth21_differences.ts";

export const shipped_failure = "response_type=token is gone";

const draft = "draft-ietf-oauth-v2-1-18";

test("the implicit grant is removed, so no token travels in a URL fragment", () => {
	assert.deepEqual(
		oauth21.responseTypes,
		["code"],
		`response_type=token is gone: tokens in the authorization response leak and cannot be sender-constrained (${draft} section 10.1)`,
	);
});

test("the password grant is removed, so no client ever sees the user's password", () => {
	assert.deepEqual(
		oauth21.grantTypes,
		["authorization_code", "client_credentials", "refresh_token"],
		`the Resource Owner Password Credentials grant is omitted (${draft} section 10, citing RFC 9700 section 2.4)`,
	);
});

test("PKCE is required for every authorization code flow", () => {
	assert.equal(
		oauth21.pkce,
		"required",
		`"Clients MUST use code_challenge and code_verifier, and authorization servers MUST enforce their use" (${draft} section 4.1.1)`,
	);
});

test("only S256 remains, because plain sends the verifier in the clear", () => {
	assert.deepEqual(oauth21.codeChallengeMethods, ["S256"], `the PKCE plain method is removed (${draft} sections 7.5.2 and 10)`);
});

test("a missing code_challenge_method is an error and never a silent downgrade to plain", () => {
	assert.equal(
		oauth21.missingCodeChallengeMethod,
		"is an error",
		`code_challenge_method is REQUIRED in OAuth 2.1, where RFC 7636 section 4.3 defaulted it to plain (${draft} section 4.1.1)`,
	);
});

test("redirect URIs are compared as exact strings, with no prefix or pattern", () => {
	assert.equal(
		oauth21.redirectUriMatch,
		"exact string",
		`"simple string comparison ... with no normalization applied" (${draft} section 4.1.1)`,
	);
});

test("a 2.1 client does not send redirect_uri to the token endpoint, because PKCE stops code injection", () => {
	assert.equal(
		oauth21.redirectUriInTokenRequest,
		"not sent",
		`the redirect_uri parameter in the token request "serves no purpose" in OAuth 2.1 (${draft} section 10.2)`,
	);
});

test("resource servers ignore an access token in the query string", () => {
	assert.equal(
		oauth21.bearerTokenInQuery,
		"ignored",
		`"resource servers MUST ignore access tokens in a URI query parameter" (${draft} section 5.1)`,
	);
});

test("access tokens use the token68 alphabet so they fit in an Authorization header", () => {
	assert.equal(oauth21.accessTokenSyntax, "token68", `"The access token string MUST conform to the token68 syntax" (${draft} section 1.4)`);
});

test("refresh tokens for public clients are sender-constrained or rotated, so a replay is detected", () => {
	assert.equal(
		oauth21.publicClientRefreshTokens,
		"sender-constrained or rotated",
		`"Authorization servers MUST utilize one of these methods to detect refresh token replay" (${draft} section 4.3.1)`,
	);
});
