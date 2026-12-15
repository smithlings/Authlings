import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";
import { createDigestServer, forgeResponse } from "./forge_digest_ha1.ts";

export const shipped_failure = "the stolen H(A1) answers the challenge";

// RFC 7616 section 3.9.1: user Mufasa, realm http-auth@example.org, password
// "Circle of Life", SHA-256. The password file holds only this hash.
const realm = "http-auth@example.org";
const ha1 = "7987c64c30e25f1b74be53f966b49b90f2808aa92faf9a00262392d7b4794232";
const nonce = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v";
const cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
const documentUrl = "http://www.example.org/dir/index.html";

test("H(A1) is the hash of username, realm and password", () => {
	const hash = crypto.createHash("sha256").update("Mufasa:http-auth@example.org:Circle of Life").digest("hex");
	assert.equal(hash, ha1, "the fixture is H(A1) of RFC 7616 section 3.4.2");
});

test("the stolen H(A1) answers the challenge", () => {
	const response = forgeResponse(ha1, { realm, nonce, nc: "00000001", cnonce, qop: "auth", method: "GET", uri: "/dir/index.html" });
	assert.equal(
		response,
		"753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1",
		"the stolen H(A1) answers the challenge: it is password-equivalent (RFC 7616 section 3.9.1 and section 5.2)",
	);
});

test("the server accepts a login forged from the password file alone", async () => {
	const server = createDigestServer(new Map([["Mufasa", ha1]]), () => nonce, realm);
	const challenge = await server(new Request(documentUrl));
	assert.equal(challenge.status, 401, "the first request is challenged (RFC 7616 section 3.3)");
	const issued = /nonce="([^"]+)"/.exec(challenge.headers.get("WWW-Authenticate") ?? "")?.[1] ?? "";
	const response = forgeResponse(ha1, { realm, nonce: issued, nc: "00000001", cnonce, qop: "auth", method: "GET", uri: "/dir/index.html" });
	const header = `Digest username="Mufasa", realm="${realm}", uri="/dir/index.html", algorithm=SHA-256, nonce="${issued}", nc=00000001, cnonce="${cnonce}", qop=auth, response="${response}"`;
	const login = await server(new Request(documentUrl, { headers: { Authorization: header } }));
	assert.equal(login.status, 200, "a response built from H(A1) logs in without the password (RFC 7616 section 5.2)");
});

test("a wrong H(A1) does not log in", async () => {
	const server = createDigestServer(new Map([["Mufasa", ha1]]), () => nonce, realm);
	await server(new Request(documentUrl));
	const wrong = forgeResponse(crypto.createHash("sha256").update("guess").digest("hex"), {
		realm,
		nonce,
		nc: "00000001",
		cnonce,
		qop: "auth",
		method: "GET",
		uri: "/dir/index.html",
	});
	const header = `Digest username="Mufasa", realm="${realm}", uri="/dir/index.html", nonce="${nonce}", nc=00000001, cnonce="${cnonce}", qop=auth, response="${wrong}"`;
	const login = await server(new Request(documentUrl, { headers: { Authorization: header } }));
	assert.equal(login.status, 401, "the server really checks the response, so the forgery above proves something");
});
