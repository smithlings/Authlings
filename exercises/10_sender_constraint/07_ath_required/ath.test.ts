import assert from "node:assert/strict";
import { test } from "node:test";
import { accessTokenHash, checkAth } from "./ath.ts";

export const shipped_failure = "a proof without ath must be refused";

// Copied verbatim from RFC 9449 figures 13 and 14.
// https://www.rfc-editor.org/rfc/rfc9449#section-7.1
const figure13Token = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";
const figure14Claims = {
	jti: "e1j3V_bKic8-LAEB",
	htm: "GET",
	htu: "https://resource.example.org/protectedresource",
	iat: 1562262618,
	ath: "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo",
};

test("a proof with no ath is refused at a resource server", async () => {
	const { ath: _, ...withoutAth } = figure14Claims;
	await assert.rejects(
		checkAth(withoutAth, figure13Token),
		"a proof without ath must be refused: it would work with any token bound to the same key (RFC 9449 section 7)",
	);
});

test("a proof made for one token is refused with another", async () => {
	await assert.rejects(
		checkAth(figure14Claims, "a-different-token-for-another-user"),
		"ath must equal the hash of the token presented with the proof (RFC 9449 section 4.3 check 12)",
	);
});

test("the RFC 9449 figure 13 token hashes to the figure 14 ath", async () => {
	assert.equal(await accessTokenHash(figure13Token), figure14Claims.ath, "ath is base64url(SHA-256(token)) (RFC 9449 section 4.2)");
	await checkAth(figure14Claims, figure13Token);
});
