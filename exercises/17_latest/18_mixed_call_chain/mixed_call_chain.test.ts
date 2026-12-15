import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { es256KeyPair } from "#kit/keys.ts";
import { base64url, signJwt, trustDomain, txnClaims, txnHeader } from "../fixtures/txn_token.ts";
import { type Deps, placeOrder, SKEW_SECONDS } from "./mixed_call_chain.ts";

export const shipped_failure = "names the Txn-Token media type";

const draft = "draft-ietf-oauth-transaction-tokens-11";
const clock = createClock(Date.UTC(2026, 11, 14));
const { privateKey, publicKey } = await es256KeyPair();
const order = { action: "BUY", ticker: "MSFT", quantity: "100" };

function deps(): Deps {
	return { key: publicKey, trustDomain, now: clock.now, seen: new Map() };
}

function request(token: string | undefined, body: unknown = order): Request {
	const headers = new Headers({ "content-type": "application/json" });
	if (token !== undefined) headers.set("txn-token", token);
	return new Request("https://orders.prod.example.com/orders", { method: "POST", headers, body: JSON.stringify(body) });
}

const mint = (overrides: Record<string, unknown> = {}, header: Record<string, unknown> = txnHeader): Promise<string> =>
	signJwt(header, txnClaims(clock.now(), overrides), privateKey);

test("a valid Txn-Token for a matching order places it", async () => {
	const response = await placeOrder(request(await mint()), deps());
	assert.equal(response.status, 201, "a token that passes every check, with a request that matches tctx, must be accepted");
});

test("the request must match the tctx the token service signed", async () => {
	for (const body of [{ ...order, ticker: "AAPL" }, { ...order, quantity: "100000" }, { ...order, action: "SELL" }, {}]) {
		const response = await placeOrder(request(await mint(), body), deps());
		assert.equal(
			response.status,
			403,
			`the request must match the tctx the token service signed: ${JSON.stringify(body)} (${draft} section 9.2.3)`,
		);
	}
	const bare = await placeOrder(request(await mint({ tctx: undefined })), deps());
	assert.equal(bare.status, 403, `a token with no tctx authorizes no order (${draft} section 9.2.3)`);
});

test("typ is a media type, so every spelling of the Txn-Token type is accepted", async () => {
	for (const typ of ["txntoken+jwt", "application/txntoken+jwt", "TxnToken+JWT", "APPLICATION/TXNTOKEN+JWT"]) {
		const response = await placeOrder(request(await mint({}, { ...txnHeader, typ })), deps());
		assert.equal(response.status, 201, `${typ} names the Txn-Token media type (${draft} section 9.1, RFC 8725bis-10 section 3.11)`);
	}
	for (const typ of ["at+jwt", "JWT", "text/txntoken+jwt", "application/txntoken+jwt+x"]) {
		const response = await placeOrder(request(await mint({}, { ...txnHeader, typ })), deps());
		assert.equal(response.status, 401, `${typ} is not a Txn-Token (${draft} section 9.1)`);
	}
});

test("a txn is accepted once, and the record goes after exp plus the skew", async () => {
	const d = deps();
	const token = await mint();
	assert.equal((await placeOrder(request(token), d)).status, 201, "the first use is accepted");
	assert.equal((await placeOrder(request(token), d)).status, 401, `a second use of the same txn is a replay (${draft} section 13.2)`);
	clock.advance((300 + SKEW_SECONDS) * 1000);
	assert.equal((await placeOrder(request(await mint({ exp: 1 })), d)).status, 401, "an expired token is refused");
	assert.equal(d.seen.size, 0, "the record of a txn that can no longer be accepted is dropped");
	clock.set(Date.UTC(2026, 11, 14));
});

test("a token is refused when it is not one compact JWS", async () => {
	const compact = await mint();
	const [header = "", payload = "", signature = ""] = compact.split(".");
	const json = JSON.stringify({ protected: header, payload, signature });
	for (const value of [json, `${compact}.${base64url("extra")}`, `${compact}, ${compact}`, `${header}.${payload}.`, ""]) {
		assert.equal(
			(await placeOrder(request(value), deps())).status,
			401,
			`only a compact JWS is a JWT: ${value.slice(0, 20)} (RFC 8725bis-10 section 3.14)`,
		);
	}
	assert.equal((await placeOrder(request(undefined), deps())).status, 401, "no header, no token");
});

test("only ES256 is accepted, in that spelling only", async () => {
	for (const alg of ["es256", "HS256", "none", "nOnE", "RS256"]) {
		assert.equal(
			(await placeOrder(request(await mint({}, { ...txnHeader, alg })), deps())).status,
			401,
			`alg ${alg} is not in the allowlist (RFC 8725bis-10 section 3.1)`,
		);
	}
});

test("a token for another Trust Domain is refused", async () => {
	assert.equal(
		(await placeOrder(request(await mint({ aud: "sandbox.example.com" })), deps())).status,
		401,
		`aud must be this Trust Domain (${draft} section 9.2)`,
	);
});

test("exp is honored with a small skew and no more", async () => {
	const token = await mint();
	clock.advance((300 + SKEW_SECONDS - 1) * 1000);
	assert.equal((await placeOrder(request(token), deps())).status, 201, "a token a few seconds past exp is accepted within the skew");
	clock.advance(1000);
	assert.equal((await placeOrder(request(token), deps())).status, 401, "past exp plus the skew it is refused");
	clock.set(Date.UTC(2026, 11, 14));
});

test("a token signed by another key is refused", async () => {
	const other = await es256KeyPair();
	const forged = await signJwt(txnHeader, txnClaims(clock.now()), other.privateKey);
	assert.equal((await placeOrder(request(forged), deps())).status, 401, "the signature must verify against the token service's key");
});
