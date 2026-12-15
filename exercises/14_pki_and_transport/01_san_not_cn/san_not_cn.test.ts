import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { matchesHost, presentedDnsNames } from "./san_not_cn.ts";

export const shipped_failure = "a certificate with no SAN presents no DNS names";

function fixture(name: string): X509Certificate {
	return new X509Certificate(readFileSync(new URL(`../fixtures/${name}.pem`, import.meta.url)));
}

test("the DNS names come from the subjectAltName extension", () => {
	assert.deepEqual(presentedDnsNames(fixture("server-san")), ["www.example.com", "api.example.com"]);
	assert.equal(matchesHost(fixture("server-san"), "api.example.com"), true);
	assert.equal(matchesHost(fixture("server-san"), "WWW.Example.COM"), true, "DNS labels compare case-insensitively (RFC 9525 section 6.3)");
	assert.equal(matchesHost(fixture("server-san"), "mail.example.com"), false);
});

test("the Common Name is never read as a host", () => {
	const cert = fixture("server-cn-only");
	assert.deepEqual(
		presentedDnsNames(cert),
		[],
		"a certificate with no SAN presents no DNS names, whatever its CN says (RFC 9525 section 2)",
	);
	assert.equal(
		matchesHost(cert, "www.example.com"),
		false,
		"a CN of www.example.com must not identify www.example.com (RFC 9525 section 2)",
	);
});
