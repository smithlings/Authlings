import assert from "node:assert/strict";
import { test } from "node:test";
import { authorize, token } from "./implicit_and_password_removed.ts";

export const shipped_failure = "unsupported_response_type: response_type=token";

const redirectUri = "https://shop.example.com/callback";

test("response_type=code redirects with a code and the state", () => {
	const target = authorize(new URLSearchParams({ response_type: "code", redirect_uri: redirectUri, state: "s-1" }));
	assert.equal(target.searchParams.get("code") !== null, true);
	assert.equal(target.searchParams.get("state"), "s-1");
});

test("response_type=token is refused and no token is put in the fragment", () => {
	const target = authorize(new URLSearchParams({ response_type: "token", redirect_uri: redirectUri, state: "s-1" }));
	assert.equal(
		target.searchParams.get("error"),
		"unsupported_response_type",
		"unsupported_response_type: response_type=token must be refused (RFC 9700 section 2.1.2, draft-ietf-oauth-v2-1-18 section 10)",
	);
	assert.equal(target.hash, "", "no access token may travel in the fragment");
});

test("grant_type=authorization_code is granted", () => {
	assert.equal(token(new URLSearchParams({ grant_type: "authorization_code", code: "c" })).status, 200);
});

test("grant_type=password is refused", () => {
	const response = token(new URLSearchParams({ grant_type: "password", username: "alice", password: "correct horse" }));
	assert.equal(response.status, 400, "the password grant must be refused (RFC 9700 section 2.4)");
	assert.equal(response.body.error, "unsupported_grant_type");
});
