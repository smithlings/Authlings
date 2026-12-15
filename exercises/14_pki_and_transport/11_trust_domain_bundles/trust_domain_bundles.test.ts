import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { type BundleMap, validateSvid } from "./trust_domain_bundles.ts";

export const shipped_failure = "an SVID signed by another trust domain's CA must be refused";

function fixture(name: string): X509Certificate {
	return new X509Certificate(readFileSync(new URL(`../fixtures/${name}.pem`, import.meta.url)));
}

const bundles: BundleMap = new Map([
	["prod.example.com", [fixture("root")]],
	["partner.example.org", [fixture("partner-root")]],
]);
const intermediate = fixture("intermediate");
const now = createClock(Date.UTC(2026, 11, 1)).now;

test("an SVID validates against the bundle of its own trust domain", () => {
	assert.equal(validateSvid([fixture("client-billing"), intermediate], bundles, now), "spiffe://prod.example.com/ns/payments/sa/billing");
	assert.equal(validateSvid([fixture("client-partner")], bundles, now), "spiffe://partner.example.org/ns/reports/sa/exporter");
});

test("an SVID signed by another trust domain's CA must be refused", () => {
	// The partner's CA can sign any name. Its signature is good, and the
	// partner root is in the bundle map, but not under prod.example.com.
	assert.equal(
		validateSvid([fixture("client-partner-claims-prod")], bundles, now),
		undefined,
		"an SVID signed by another trust domain's CA must be refused: use only the bundle of the trust domain the SVID resides in (Trust Domain and Bundle section 3)",
	);
});

test("an SVID from a trust domain with no bundle is refused", () => {
	const prodOnly: BundleMap = new Map([["prod.example.com", [fixture("root")]]]);
	assert.equal(
		validateSvid([fixture("client-partner")], prodOnly, now),
		undefined,
		"no bundle means no trust (Trust Domain and Bundle section 3)",
	);
});

test("an expired SVID is refused", () => {
	assert.equal(validateSvid([fixture("client-expired"), intermediate], bundles, now), undefined);
});

test("an SVID with two URI SANs is refused", () => {
	assert.equal(validateSvid([fixture("client-two-uris"), intermediate], bundles, now), undefined, "X509-SVID section 2");
});
