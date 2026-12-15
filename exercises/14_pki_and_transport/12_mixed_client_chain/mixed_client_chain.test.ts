import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { authorize, type BundleMap } from "./mixed_client_chain.ts";

export const shipped_failure = "a certificate for server use only must not authenticate a client";

function fixture(name: string): X509Certificate {
	return new X509Certificate(readFileSync(new URL(`../fixtures/${name}.pem`, import.meta.url)));
}

const bundles: BundleMap = new Map([
	["prod.example.com", [fixture("root")]],
	["partner.example.org", [fixture("partner-root")]],
]);
const intermediate = fixture("intermediate");
const now = createClock(Date.UTC(2026, 11, 1)).now;

function call(name: string): ReturnType<typeof authorize> {
	return authorize([fixture(name), intermediate], bundles, now);
}

test("the billing service is identified and gets its scopes", () => {
	assert.deepEqual(call("client-billing"), {
		identity: "spiffe://prod.example.com/ns/payments/sa/billing",
		scopes: ["invoices:write"],
	});
});

test("a certificate for server use only must not authenticate a client", () => {
	assert.equal(
		call("client-server-eku"),
		undefined,
		"a certificate for server use only must not authenticate a client: EKU must list clientAuth (RFC 5280 section 4.2.1.12)",
	);
});

test("a partner client is authorized under its own trust domain", () => {
	assert.deepEqual(authorize([fixture("client-partner")], bundles, now), {
		identity: "spiffe://partner.example.org/ns/reports/sa/exporter",
		scopes: ["reports:read"],
	});
});

test("a partner CA cannot vouch for a prod identity", () => {
	assert.equal(
		authorize([fixture("client-partner-claims-prod")], bundles, now),
		undefined,
		"validate only against the bundle of the SVID's own trust domain (Trust Domain and Bundle section 3)",
	);
});

test("a service account named like an Object.prototype member has no grant", () => {
	assert.equal(
		call("client-constructor"),
		undefined,
		"a grant lookup by name must find only entries that were put there: Object.prototype.constructor is not a grant",
	);
});

test("a valid caller with no grant is refused", () => {
	assert.equal(call("client-sandbox"), undefined, "no grant means no access");
});

test("the checks of the earlier exercises still hold", () => {
	assert.equal(call("client-expired"), undefined, "an expired certificate is refused (RFC 5280 section 6.1.3 (a)(2))");
	assert.equal(call("client-two-uris"), undefined, "two URI SANs are refused (X509-SVID section 2)");
	assert.equal(call("client-root-path"), undefined, "a leaf SVID needs a non-root path (X509-SVID section 3.1)");
	assert.equal(
		authorize([fixture("forged-by-leaf"), fixture("leaf-no-bc"), intermediate], bundles, now),
		undefined,
		"a leaf must not issue (RFC 5280 section 6.1.4 (k))",
	);
});
