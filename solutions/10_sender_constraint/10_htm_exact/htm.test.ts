import assert from "node:assert/strict";
import { test } from "node:test";
import { checkTarget } from "./htm.ts";

export const shipped_failure = "a GET proof must not authorize a DELETE";

const ORIGIN = "https://api.example.com";
const getProof = { htm: "GET", htu: `${ORIGIN}/accounts/42` };

test("a proof made for GET is refused on a DELETE to the same URI", () => {
	const replayed = new Request(`${ORIGIN}/accounts/42`, { method: "DELETE" });
	assert.throws(
		() => checkTarget(getProof, replayed, ORIGIN),
		"a GET proof must not authorize a DELETE on the same URI (RFC 9449 section 4.3 check 8)",
	);
});

test("htm is compared with its case", () => {
	assert.throws(
		() => checkTarget({ ...getProof, htm: "get" }, new Request(`${ORIGIN}/accounts/42`), ORIGIN),
		"get is not GET: methods are case-sensitive (RFC 9110 section 9.1)",
	);
});

test("a proof without htm is refused", () => {
	assert.throws(
		() => checkTarget({ htu: getProof.htu }, new Request(`${ORIGIN}/accounts/42`), ORIGIN),
		"htm is a required claim (RFC 9449 section 4.2)",
	);
});

test("a proof for this method and URI is accepted", () => {
	assert.doesNotThrow(() => checkTarget(getProof, new Request(`${ORIGIN}/accounts/42`), ORIGIN), "a matching proof must pass");
	const post = { htm: "POST", htu: `${ORIGIN}/accounts/42/transfers` };
	assert.doesNotThrow(() => checkTarget(post, new Request(`${ORIGIN}/accounts/42/transfers`, { method: "POST" }), ORIGIN));
});
