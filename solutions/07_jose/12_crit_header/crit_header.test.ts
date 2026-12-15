import assert from "node:assert/strict";
import { test } from "node:test";
import { hs256Key } from "#kit/keys.ts";
import { accessClaims, audience, hmacSigner, sign, start } from "../fixtures/tokens.ts";
import { verifyJwt } from "./crit_header.ts";

export const shipped_failure = "a token with an unknown critical header must be refused";

const options = { understood: ["x-tenant"], audience };

test("a validly signed token that lists an unknown critical header is refused", async () => {
	const key = await hs256Key();
	for (const crit of [["x-risk-policy"], ["exp"], ["x-tenant", "x-risk-policy"]]) {
		const token = await sign(
			{ alg: "HS256", crit, "x-risk-policy": "deny-export", exp: 1363284000, "x-tenant": "acme" },
			accessClaims(start),
			hmacSigner(key),
		);
		assert.equal(
			await verifyJwt(token, key, options),
			undefined,
			`a token with an unknown critical header must be refused: crit ${JSON.stringify(crit)} (RFC 7515 section 4.1.11)`,
		);
	}
});

test("a crit that is empty or not an array is refused", async () => {
	const key = await hs256Key();
	for (const crit of [[], "x-tenant", null, [7]]) {
		const token = await sign({ alg: "HS256", crit }, accessClaims(start), hmacSigner(key));
		assert.equal(await verifyJwt(token, key, options), undefined, `crit ${JSON.stringify(crit)} is malformed (RFC 7515 section 4.1.11)`);
	}
});

test("a token without crit, or with only understood names, is accepted", async () => {
	const key = await hs256Key();
	const plain = await sign({ alg: "HS256" }, accessClaims(start), hmacSigner(key));
	assert.ok(await verifyJwt(plain, key, options), "no crit means nothing to refuse");
	const known = await sign({ alg: "HS256", crit: ["x-tenant"], "x-tenant": "acme" }, accessClaims(start), hmacSigner(key));
	assert.ok(await verifyJwt(known, key, options), "a crit naming an extension this service understands is accepted");
});
