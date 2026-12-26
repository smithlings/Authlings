import assert from "node:assert/strict";
import { test } from "node:test";
import { parseSpiffeId } from "./spiffe_id_syntax.ts";

export const shipped_failure = "a path with . or .. segments makes the ID invalid";

test("a SPIFFE ID splits into trust domain and path", () => {
	assert.deepEqual(parseSpiffeId("spiffe://prod.example.com/ns/payments/sa/billing"), {
		trustDomain: "prod.example.com",
		path: "/ns/payments/sa/billing",
	});
	assert.deepEqual(parseSpiffeId("spiffe://prod.example.com"), { trustDomain: "prod.example.com", path: "" });
	assert.deepEqual(parseSpiffeId("spiffe://k8s_west.example.com/9eebccd2-12bf-40a6-b262-65fe0487d453"), {
		trustDomain: "k8s_west.example.com",
		path: "/9eebccd2-12bf-40a6-b262-65fe0487d453",
	});
	assert.deepEqual(parseSpiffeId("spiffe://prod.example.com/Caps/v1.2/a..b"), {
		trustDomain: "prod.example.com",
		path: "/Caps/v1.2/a..b",
	});
});

test("a path with . or .. segments makes the ID invalid", () => {
	// A URL parser resolves this to .../ns/payments/sa/billing, a different
	// identity from the one in the certificate.
	assert.equal(
		parseSpiffeId("spiffe://prod.example.com/ns/dev/../payments/sa/billing"),
		undefined,
		"a path with . or .. segments makes the ID invalid, and it must not be resolved (SPIFFE-ID section 2.2)",
	);
	assert.equal(
		parseSpiffeId("spiffe://prod.example.com/ns/./payments"),
		undefined,
		"a . segment makes the ID invalid (SPIFFE-ID section 2.2)",
	);
});

test("a SPIFFE ID has no query or fragment", () => {
	for (const id of [
		"spiffe://prod.example.com/ns/payments?x=1",
		"spiffe://prod.example.com/ns/payments#frag",
		"spiffe://prod.example.com?x=1",
	]) {
		assert.equal(parseSpiffeId(id), undefined, `${id} has a query or fragment (SPIFFE-ID section 2)`);
	}
});

test("the trust domain is a lowercase host with no userinfo, port or escapes", () => {
	const invalid = [
		"spiffe:///ns/payments",
		"spiffe://Prod.Example.com/ns/payments",
		"spiffe://admin@prod.example.com/ns/payments",
		"spiffe://prod.example.com:8443/ns/payments",
		"spiffe://pr%6Fd.example.com/ns/payments",
		"spiffe://[::1]/ns/payments",
	];
	for (const id of invalid) {
		assert.equal(parseSpiffeId(id), undefined, `${id} breaks a trust domain rule (SPIFFE-ID section 2.1)`);
	}
});

test("a path has no empty segment, trailing slash or percent-encoding", () => {
	const invalid = [
		"spiffe://prod.example.com//ns/payments",
		"spiffe://prod.example.com/ns/payments/",
		"spiffe://prod.example.com/",
		"spiffe://prod.example.com/ns%2Fpayments",
		"spiffe://prod.example.com/ns/pay ments",
		"spiffe://prod.example.com/ns/payments\\sa",
	];
	for (const id of invalid) {
		assert.equal(parseSpiffeId(id), undefined, `${id} breaks a path rule (SPIFFE-ID section 2.2)`);
	}
});

test("another scheme is refused", () => {
	assert.equal(parseSpiffeId("https://prod.example.com/ns/payments"), undefined, "the scheme must be spiffe (SPIFFE-ID section 2)");
	assert.equal(parseSpiffeId("prod.example.com/ns/payments"), undefined);
});
