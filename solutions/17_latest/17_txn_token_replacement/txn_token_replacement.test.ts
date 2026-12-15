import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { replaceTxnToken, type TxnClaims } from "./txn_token_replacement.ts";

export const shipped_failure = "a replacement must not widen the scope of the Txn-Token it replaces";

const draft = "draft-ietf-oauth-transaction-tokens-11";
const clock = createClock(Date.UTC(2026, 11, 14));
const iat = Math.floor(clock.now() / 1000);

const input: TxnClaims = {
	iat,
	exp: iat + 300,
	aud: "prod.example.com",
	txn: "9d3f8c52-1b0e-4c6a-8f55-0a2d6f7e91b4",
	sub: "user:6f1d2c1e",
	scope: "orders.read orders.create",
	tctx: { action: "BUY", ticker: "MSFT" },
	req_wl: "gateway.prod.example.com",
};

test("a replacement may carry less scope", () => {
	const claims = replaceTxnToken(input, { scope: "orders.read" }, clock.now);
	assert.equal(claims?.scope, "orders.read", `a replacement may reduce the scope of permitted actions (${draft} section 13.15)`);
	assert.equal(claims?.txn, input.txn, "txn is kept");
	assert.equal(claims?.sub, input.sub, "sub is kept");
	assert.equal(claims?.aud, input.aud, "aud is kept");
});

test("a replacement may carry the same scope, and may add values to tctx", () => {
	const claims = replaceTxnToken(input, { scope: "orders.create orders.read", tctx: { quantity: "100" } }, clock.now);
	assert.ok(claims, "the same scope is not a widening");
	assert.deepEqual(
		claims.tctx,
		{ action: "BUY", ticker: "MSFT", quantity: "100" },
		`additional asserted values are allowed (${draft} section 13.15)`,
	);
});

test("a replacement must not widen the scope of the Txn-Token it replaces", () => {
	for (const scope of ["orders.read orders.create orders.delete", "admin", "orders.read orders.refund", "orders.reads"]) {
		assert.equal(
			replaceTxnToken(input, { scope }, clock.now),
			undefined,
			`a replacement must not widen the scope of the Txn-Token it replaces: "${scope}" (${draft} section 13.15)`,
		);
	}
});

test("an asserted value cannot be changed", () => {
	assert.equal(
		replaceTxnToken(input, { scope: "orders.read", tctx: { action: "SELL" } }, clock.now),
		undefined,
		`a changed tctx value could expand what is permitted (${draft} section 13.15)`,
	);
});

test("txn, sub and aud cannot be changed", () => {
	for (const change of [{ txn: "0c7e44aa-6f21-47d0-b3a9-5e8d12c0f6d3" }, { sub: "user:admin" }, { aud: "sandbox.example.com" }]) {
		assert.equal(
			replaceTxnToken(input, { scope: "orders.read", ...change }, clock.now),
			undefined,
			`${Object.keys(change)[0]} must not change (${draft} section 13.15)`,
		);
	}
});

test("an expired Txn-Token is not replaced", () => {
	const later = createClock(clock.now());
	later.advance(300_000);
	assert.equal(
		replaceTxnToken(input, { scope: "orders.read" }, later.now),
		undefined,
		`no new token for an expired one (${draft} section 13.15)`,
	);
});
