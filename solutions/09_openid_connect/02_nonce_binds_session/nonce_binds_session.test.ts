import assert from "node:assert/strict";
import { test } from "node:test";
import { beginLogin, completeLogin, type Session } from "./nonce_binds_session.ts";

export const shipped_failure = "another session";

test("an ID token that carries the nonce this session sent signs the user in", () => {
	const session: Session = {};
	const nonce = beginLogin(session);
	assert.equal(completeLogin(session, { sub: "u-4821", nonce }), "u-4821", "the nonce matches, so the login completes");
});

test("an ID token minted for another session is refused", () => {
	const victim: Session = {};
	beginLogin(victim);
	const attacker: Session = {};
	const attackersNonce = beginLogin(attacker);
	assert.equal(
		completeLogin(victim, { sub: "mallory", nonce: attackersNonce }),
		undefined,
		"the nonce belongs to another session, so the token must be refused (RFC 9700 section 4.5.3.2)",
	);
});

test("an ID token with no nonce is refused after a nonce was sent", () => {
	const session: Session = {};
	beginLogin(session);
	assert.equal(
		completeLogin(session, { sub: "mallory" }),
		undefined,
		"a nonce was sent, so a nonce claim must be present (OpenID Connect Core 1.0 section 3.1.3.7)",
	);
});

test("an ID token is refused when this session has no login in progress", () => {
	assert.equal(
		completeLogin({}, { sub: "mallory" }),
		undefined,
		"no login is in progress, and a missing nonce must not equal a missing nonce",
	);
});

test("an ID token is accepted once", () => {
	const session: Session = {};
	const nonce = beginLogin(session);
	assert.equal(completeLogin(session, { sub: "u-4821", nonce }), "u-4821");
	assert.equal(
		completeLogin(session, { sub: "u-4821", nonce }),
		undefined,
		"the nonce is used up, so a replayed token must be refused (OpenID Connect Core 1.0 section 3.1.3.7)",
	);
});
