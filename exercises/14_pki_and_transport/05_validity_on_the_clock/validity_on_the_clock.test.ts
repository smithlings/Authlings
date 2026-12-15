import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { chainsTo } from "./validity_on_the_clock.ts";

export const shipped_failure = "an expired certificate must be refused";

function fixture(name: string): X509Certificate {
	return new X509Certificate(readFileSync(new URL(`../fixtures/${name}.pem`, import.meta.url)));
}

const root = fixture("root");
const intermediate = fixture("intermediate");
const december = Date.UTC(2026, 11, 1);

test("a current certificate is accepted", () => {
	const clock = createClock(december);
	assert.equal(chainsTo([fixture("server-san"), intermediate], root, clock.now), true);
});

test("an expired certificate is refused", () => {
	const clock = createClock(december);
	assert.equal(
		chainsTo([fixture("server-expired"), intermediate], root, clock.now),
		false,
		"an expired certificate must be refused, even with a good signature (RFC 5280 section 6.1.3 (a)(2))",
	);
});

test("a certificate is refused before its notBefore", () => {
	const clock = createClock(december);
	assert.equal(
		chainsTo([fixture("server-not-yet-valid"), intermediate], root, clock.now),
		false,
		"a certificate must be refused before notBefore (RFC 5280 section 4.1.2.5)",
	);
});

test("both ends of the validity period are inside it", () => {
	const cert = fixture("server-expired");
	const clock = createClock(cert.validToDate.getTime());
	assert.equal(
		chainsTo([cert, intermediate], root, clock.now),
		true,
		"notAfter itself is inside the period (RFC 5280 section 4.1.2.5, inclusive)",
	);
	clock.advance(1000);
	assert.equal(chainsTo([cert, intermediate], root, clock.now), false, "one second after notAfter is outside the period");
	clock.set(cert.validFromDate.getTime());
	assert.equal(
		chainsTo([cert, intermediate], root, clock.now),
		true,
		"notBefore itself is inside the period (RFC 5280 section 4.1.2.5, inclusive)",
	);
	clock.set(cert.validFromDate.getTime() - 1000);
	assert.equal(chainsTo([cert, intermediate], root, clock.now), false, "one second before notBefore is outside the period");
});

test("the path still needs a CA at every link", () => {
	const clock = createClock(december);
	assert.equal(chainsTo([fixture("forged-by-leaf"), fixture("leaf-no-bc"), intermediate], root, clock.now), false);
});
