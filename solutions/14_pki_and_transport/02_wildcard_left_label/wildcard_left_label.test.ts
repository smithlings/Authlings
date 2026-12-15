import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { matchesHost, matchesPresented } from "./wildcard_left_label.ts";

export const shipped_failure = "a wildcard matches one label (RFC";

function san(name: string): string | undefined {
	return new X509Certificate(readFileSync(new URL(`../fixtures/${name}.pem`, import.meta.url))).subjectAltName;
}

test("a wildcard in the left-most label matches one label", () => {
	assert.equal(matchesPresented("*.example.com", "www.example.com"), true);
	assert.equal(matchesPresented("*.example.com", "API.Example.com"), true, "labels compare case-insensitively (RFC 9525 section 6.3)");
	assert.equal(matchesPresented("www.example.com", "www.example.com"), true);
});

test("a wildcard never matches more or fewer than one label", () => {
	assert.equal(matchesPresented("*.example.com", "a.b.example.com"), false, "a wildcard matches one label (RFC 9525 section 6.3)");
	assert.equal(
		matchesPresented("*.example.com", "example.com"),
		false,
		"a wildcard matches one label, so zero labels do not match (RFC 9525 section 6.3)",
	);
	assert.equal(matchesPresented("*.example.com", ".example.com"), false, "an empty label is not a label (RFC 9525 section 6.3)");
});

test("a wildcard anywhere but the whole left-most label makes the name invalid", () => {
	for (const presented of ["w*.example.com", "*w.example.com", "www.*.com", "*.*.example.com", "**.example.com"]) {
		for (const reference of ["www.example.com", "www.ww.example.com", "www.example.com.com", "w.example.com"]) {
			assert.equal(
				matchesPresented(presented, reference),
				false,
				`${presented} is an invalid presented identifier and must not match ${reference} (RFC 9525 section 6.3)`,
			);
		}
	}
});

test("the rule applies to the names a certificate presents", () => {
	assert.equal(matchesHost(san("server-wildcard"), "shop.example.com"), true);
	assert.equal(
		matchesHost(san("server-wildcard"), "eu.shop.example.com"),
		false,
		"*.example.com must not cover eu.shop.example.com (RFC 9525 section 6.3)",
	);
	assert.equal(
		matchesHost(san("server-partial-wildcard"), "www.example.com"),
		false,
		"w*.example.com is invalid and must be ignored (RFC 9525 section 6.3)",
	);
});
