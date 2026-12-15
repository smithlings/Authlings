import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { es256KeyPair } from "#kit/keys.ts";
import { signJwt, trustDomain, txnClaims, txnHeader } from "../fixtures/txn_token.ts";
import { verifyTxnToken } from "./txn_token_trust_domain.ts";

export const shipped_failure = "a Txn-Token for another Trust Domain must be refused";

const draft = "draft-ietf-oauth-transaction-tokens-11";
const clock = createClock(Date.UTC(2026, 11, 14));
const { privateKey, publicKey } = await es256KeyPair();
const options = { key: publicKey, trustDomain, now: clock.now };
const sign = (overrides: Record<string, unknown> = {}, header: Record<string, unknown> = txnHeader): Promise<string> =>
	signJwt(header, txnClaims(clock.now(), overrides), privateKey);

test("a Txn-Token for this Trust Domain is accepted", async () => {
	const claims = await verifyTxnToken(await sign(), options);
	assert.equal(claims?.aud, trustDomain, "a signed, unexpired token for this domain must be accepted (section 12.2)");
});

test("a Txn-Token minted for another Trust Domain is refused, though the signature is good", async () => {
	for (const aud of ["sandbox.example.com", "prod.example.com.attacker.invalid", "PROD.EXAMPLE.COM"]) {
		assert.equal(
			await verifyTxnToken(await sign({ aud }), options),
			undefined,
			`a Txn-Token for another Trust Domain must be refused: aud ${aud} (${draft} section 9.2)`,
		);
	}
});

test("an aud array is refused, even when it names this domain", async () => {
	for (const aud of [[trustDomain, "sandbox.example.com"], ["sandbox.example.com", "staging.example.com"], [trustDomain]]) {
		assert.equal(await verifyTxnToken(await sign({ aud }), options), undefined, `aud must be the one Trust Domain (${draft} section 9.2)`);
	}
	assert.equal(await verifyTxnToken(await sign({ aud: undefined }), options), undefined, `aud is REQUIRED (${draft} section 9.2)`);
});

test("an expired Txn-Token is refused, and a token one second before exp is not", async () => {
	const token = await sign();
	clock.advance(299_000);
	assert.ok(await verifyTxnToken(token, options), "one second before exp the token is valid");
	clock.advance(1000);
	assert.equal(await verifyTxnToken(token, options), undefined, `a Txn-Token past exp is refused (${draft} section 12.2)`);
	clock.set(Date.UTC(2026, 11, 14));
});

test("a token with another typ is refused", async () => {
	for (const typ of ["at+jwt", "JWT", "application/at+jwt"]) {
		assert.equal(
			await verifyTxnToken(await sign({}, { ...txnHeader, typ }), options),
			undefined,
			`typ ${typ} is not a Txn-Token (${draft} section 9.1)`,
		);
	}
});

test("a token signed with another key is refused", async () => {
	const other = await es256KeyPair();
	const forged = await signJwt(txnHeader, txnClaims(clock.now()), other.privateKey);
	assert.equal(
		await verifyTxnToken(forged, options),
		undefined,
		`the signature must verify against the token service's key (${draft} section 12.2)`,
	);
});
