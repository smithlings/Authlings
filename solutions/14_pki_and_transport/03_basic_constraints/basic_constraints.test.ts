import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { chainsTo } from "./basic_constraints.ts";

export const shipped_failure = "a leaf certificate must not act as an issuer";

function fixture(name: string): X509Certificate {
	return new X509Certificate(readFileSync(new URL(`../fixtures/${name}.pem`, import.meta.url)));
}

const root = fixture("root");
const intermediate = fixture("intermediate");

test("a server certificate chains to the root through the intermediate", () => {
	assert.equal(chainsTo([fixture("server-san"), intermediate], root), true);
	assert.equal(chainsTo([intermediate], root), true);
});

test("a chain to another root is refused", () => {
	assert.equal(chainsTo([fixture("server-san"), intermediate], fixture("partner-root")), false);
	assert.equal(chainsTo([fixture("server-san")], root), false, "a leaf the root did not sign must be refused");
});

test("a certificate signed by a leaf is refused", () => {
	const leaf = fixture("leaf-no-bc");
	const forged = fixture("forged-by-leaf");
	assert.equal(chainsTo([leaf, intermediate], root), true, "the leaf itself is a valid certificate for shop.example.org");
	assert.equal(
		chainsTo([forged, leaf, intermediate], root),
		false,
		"a leaf certificate must not act as an issuer: it has no basicConstraints cA (RFC 5280 section 6.1.4 (k))",
	);
});
