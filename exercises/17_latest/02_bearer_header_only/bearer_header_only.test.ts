import assert from "node:assert/strict";
import { test } from "node:test";
import { bearerToken } from "./bearer_header_only.ts";

export const shipped_failure = "a token in the query string must be ignored";

const api = "https://api.example.com/v1/invoices";
const token = "mF_9.B5f-4.1JqM";

test("a token in the query string is not read, because URLs are logged and leaked", async () => {
	const request = new Request(`${api}?access_token=${token}`);
	assert.equal(await bearerToken(request), undefined, "a token in the query string must be ignored (draft-ietf-oauth-v2-1-18 section 5.1)");
});

test("the Authorization header carries the token, whatever the case of the scheme", async () => {
	for (const scheme of ["Bearer", "bearer", "BEARER", "bEaReR"]) {
		const request = new Request(api, { headers: { authorization: `${scheme} ${token}` } });
		assert.equal(await bearerToken(request), token, `"${scheme}" is a valid scheme name (draft-ietf-oauth-v2-1-18 section 5.1.1)`);
	}
});

test("a header token is used and a query token next to it is ignored", async () => {
	const request = new Request(`${api}?access_token=stolen-from-a-log`, { headers: { authorization: `Bearer ${token}` } });
	assert.equal(await bearerToken(request), token, "the query token must be ignored (draft-ietf-oauth-v2-1-18 section 5.1)");
});

test("a form body may carry the token on a POST", async () => {
	const request = new Request(api, {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded" },
		body: `access_token=${token}`,
	});
	assert.equal(await bearerToken(request), token, "the form-encoded method is allowed on POST (draft-ietf-oauth-v2-1-18 section 5.1.2)");
});

test("two methods in one request are refused", async () => {
	const request = new Request(api, {
		method: "POST",
		headers: { authorization: `Bearer ${token}`, "content-type": "application/x-www-form-urlencoded" },
		body: "access_token=another-token",
	});
	assert.equal(
		await bearerToken(request),
		undefined,
		'clients "MUST NOT use more than one method to transmit the token" (draft-ietf-oauth-v2-1-18 section 5.1)',
	);
});

test("a token outside the token68 alphabet is refused", async () => {
	const request = new Request(api, { headers: { authorization: 'Bearer abc"def' } });
	assert.equal(await bearerToken(request), undefined, "access tokens MUST conform to token68 (draft-ietf-oauth-v2-1-18 section 1.4)");
});
