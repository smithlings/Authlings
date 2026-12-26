import assert from "node:assert/strict";
import { test } from "node:test";
import { jwkThumbprint } from "./thumbprint.ts";

export const shipped_failure = "the RFC 7638 section 3.1 key must hash to NzbLsXh8";

// Copied verbatim from RFC 7638 section 3.1, with the display line breaks
// in "n" removed. https://www.rfc-editor.org/rfc/rfc7638#section-3.1
const rfc7638Key = {
	kty: "RSA",
	n:
		"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn6" +
		"4tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n9" +
		"1CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
	e: "AQAB",
	alg: "RS256",
	kid: "2011-04-29",
};

// Copied verbatim from RFC 9449 figure 4; its thumbprint is the cnf.jkt of
// figure 9. https://www.rfc-editor.org/rfc/rfc9449#section-6.1
const rfc9449Key = {
	kty: "EC",
	x: "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
	y: "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
	crv: "P-256",
};

// Copied verbatim from RFC 8037 appendix A.2 and A.3.
// https://www.rfc-editor.org/rfc/rfc8037#appendix-A.3
const rfc8037Key = { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" };

test("the RFC 7638 example key hashes to the published thumbprint, kid and alg ignored", async () => {
	assert.equal(
		await jwkThumbprint(rfc7638Key),
		"NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
		"the RFC 7638 section 3.1 key must hash to NzbLsXh8...: only e, kty and n, in that order, no whitespace (RFC 7638 sections 3.2 and 3.3)",
	);
});

test("the RFC 9449 example key hashes to the cnf.jkt of figure 9", async () => {
	assert.equal(
		await jwkThumbprint(rfc9449Key),
		"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
		"the figure 4 key arrives as kty, x, y, crv; the hash input is crv, kty, x, y (RFC 7638 section 3.3)",
	);
});

test("the RFC 8037 Ed25519 key hashes to the published thumbprint", async () => {
	assert.equal(
		await jwkThumbprint(rfc8037Key),
		"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
		"an OKP key hashes crv, kty and x (RFC 8037 appendix A.3)",
	);
});

test("optional members and member order do not change the thumbprint", async () => {
	const decorated = { use: "sig", kid: "printer-1", crv: "P-256", y: rfc9449Key.y, x: rfc9449Key.x, kty: "EC", alg: "ES256" };
	assert.equal(
		await jwkThumbprint(decorated),
		"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
		"a thumbprint names the key without its attributes (RFC 7638 section 3.2.2)",
	);
});

test("a key missing a required member has no thumbprint", async () => {
	await assert.rejects(
		jwkThumbprint({ kty: "EC", crv: "P-256", x: rfc9449Key.x }),
		"an EC key without y is not a key (RFC 7638 section 3.2)",
	);
});
