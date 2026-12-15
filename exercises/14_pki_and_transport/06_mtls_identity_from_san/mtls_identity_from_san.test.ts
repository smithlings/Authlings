import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { clientIdentity, mayCallBilling } from "./mtls_identity_from_san.ts";

export const shipped_failure = "the identity is the URI SAN, so the subject plays no part";

function fixture(name: string): X509Certificate {
	return new X509Certificate(readFileSync(new URL(`../fixtures/${name}.pem`, import.meta.url)));
}

test("the billing service is identified by its URI SAN", () => {
	assert.equal(clientIdentity(fixture("client-billing")), "spiffe://prod.example.com/ns/payments/sa/billing");
	assert.equal(mayCallBilling(fixture("client-billing")), true);
});

test("a subject that contains the right CN does not make the right client", () => {
	const sandbox = fixture("client-sandbox");
	assert.equal(
		clientIdentity(sandbox),
		"spiffe://prod.example.com/ns/sandbox/sa/ci",
		"the identity is the URI SAN, so the subject plays no part (X509-SVID section 2)",
	);
	assert.equal(mayCallBilling(sandbox), false, "CN=billing-sandbox must not pass as billing");
});

test("a certificate with more than one URI SAN has no identity", () => {
	assert.equal(
		clientIdentity(fixture("client-two-uris")),
		undefined,
		"validators encountering more than one URI SAN MUST reject the SVID (X509-SVID section 2)",
	);
	assert.equal(mayCallBilling(fixture("client-two-uris")), false);
});

test("a certificate with no URI SAN has no identity", () => {
	assert.equal(clientIdentity(fixture("server-san")), undefined);
});
