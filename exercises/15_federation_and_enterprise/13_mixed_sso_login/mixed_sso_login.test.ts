import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { ed25519KeyPair } from "#kit/keys.ts";
import { ACS, fields, IDP, SP, signedAssertion } from "../saml_model/world.ts";
import { assertion, response, signElement } from "../saml_model/xml.ts";
import { consumeResponse, type ServiceProvider } from "./mixed_sso_login.ts";

export const shipped_failure = "the same NameID from another IdP must be a different account";

const OTHER_IDP = "https://idp.example.org/metadata";
const first = await ed25519KeyPair();
const second = await ed25519KeyPair();
const clock = createClock(Date.parse("2026-12-01T12:00:00.000Z"));

function newSp(): ServiceProvider {
	return {
		idps: [
			{ issuer: IDP, key: first.publicKey },
			{ issuer: OTHER_IDP, key: second.publicKey },
		],
		accounts: new Map(),
		sessions: new Set(),
		expected: { audience: SP, recipient: ACS, pending: new Set(["_req1", "_req2"]), now: clock.now },
	};
}

test("the same NameID from another IdP must be a different account", async () => {
	const sp = newSp();
	const fromFirst = await signedAssertion(first.privateKey, "_a1", "alice@example.com", { inResponseTo: "_req1" });
	const fromSecond = await signedAssertion(second.privateKey, "_a2", "alice@example.com", { issuer: OTHER_IDP, inResponseTo: "_req2" });
	const one = await consumeResponse(sp, response("_r1", fromFirst), undefined);
	const two = await consumeResponse(sp, response("_r2", fromSecond), undefined);
	assert.ok(one !== null && two !== null, "both genuine responses log in");
	assert.notEqual(
		one.accountId,
		two.accountId,
		"the same NameID from another IdP must be a different account: key by issuer and NameID (OpenID Connect Core section 5.7)",
	);
});

test("a wrapped response logs in the signed subject", async () => {
	const sp = newSp();
	const signed = await signedAssertion(first.privateKey, "_a1", "alice@example.com", { inResponseTo: "_req1" });
	const wrapped = response("_r1", assertion(fields("_attacker", "admin@example.com", { inResponseTo: "_req1" })), signed);
	const result = await consumeResponse(sp, wrapped, undefined);
	const genuine = await consumeResponse(newSp(), response("_r1", signed), undefined);
	assert.equal(result?.accountId, genuine?.accountId, "the account must come from the signed assertion (SAML Core section 5.4.2)");
	assert.equal(sp.accounts.size, 1);
	assert.ok(
		[...sp.accounts.keys()].every((key) => !key.includes("admin@example.com")),
		"the unsigned NameID must not reach the account table",
	);
});

test("login issues a new session id, whatever the browser sent", async () => {
	const sp = newSp();
	sp.sessions.add("planted-by-attacker");
	const signed = await signedAssertion(first.privateKey, "_a1", "alice@example.com", { inResponseTo: "_req1" });
	const result = await consumeResponse(sp, response("_r1", signed), "planted-by-attacker");
	assert.ok(result !== null);
	assert.notEqual(
		result.sessionId,
		"planted-by-attacker",
		"a session id chosen before login must not survive it (OWASP Session Management Cheat Sheet, renew after authentication)",
	);
});

test("regression check: the session cookie carries the __Host- attributes", async () => {
	const sp = newSp();
	const signed = await signedAssertion(first.privateKey, "_a1", "alice@example.com", { inResponseTo: "_req1" });
	const result = await consumeResponse(sp, response("_r1", signed), undefined);
	assert.ok(result !== null);
	assert.match(
		result.setCookie,
		/^__Host-session=[^;]+; Path=\/; Secure; HttpOnly/,
		"__Host- needs Secure, Path=/ and no Domain (RFC 6265bis section 4.1.3)",
	);
	assert.ok(!/Domain=/i.test(result.setCookie));
});

test("regression check: an assertion that no request asked for is refused", async () => {
	const sp = newSp();
	const unsolicited = await signedAssertion(first.privateKey, "_a1", "alice@example.com");
	assert.equal(await consumeResponse(sp, response("_r1", unsolicited), undefined), null);
});

test("regression check: an assertion signed by an unknown key is refused", async () => {
	const sp = newSp();
	const stranger = await ed25519KeyPair();
	const signed = await signElement(assertion(fields("_a1", "alice@example.com", { inResponseTo: "_req1" })), stranger.privateKey);
	assert.equal(await consumeResponse(sp, response("_r1", signed), undefined), null);
});
