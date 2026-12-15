import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { es256KeyPair } from "#kit/keys.ts";
import { type Json, signJwt } from "../fixtures/jws.ts";
import { backchannelLogout, type RelyingParty } from "./backchannel_logout_token.ts";

export const shipped_failure = "events";

const issuer = "https://id.example.com";
const event = "http://schemas.openid.net/event/backchannel-logout";
const clock = createClock(Date.UTC(2026, 11, 1));
const keys = await es256KeyPair();

function relyingParty(): RelyingParty {
	return {
		issuer,
		clientId: "shop-web",
		publicKey: keys.publicKey,
		sessions: [
			{ id: "s-1", issuer, sub: "u-alice", sid: "sid-laptop" },
			{ id: "s-2", issuer, sub: "u-alice", sid: "sid-phone" },
			{ id: "s-3", issuer, sub: "u-bob", sid: "sid-bob" },
		],
	};
}

function claims(extra: Json): Json {
	const iat = Math.floor(clock.now() / 1000);
	return { iss: issuer, aud: "shop-web", iat, exp: iat + 120, jti: crypto.randomUUID(), ...extra };
}

async function post(rp: RelyingParty, token: Json, header: Json = { alg: "ES256", typ: "logout+jwt" }): Promise<Response> {
	const logoutToken = await signJwt(header, token, keys.privateKey);
	const body = new URLSearchParams({ logout_token: logoutToken });
	return backchannelLogout(new Request("https://app.example.com/backchannel_logout", { method: "POST", body }), rp, clock.now);
}

const ids = (rp: RelyingParty): string[] => rp.sessions.map((session) => session.id);

test("a logout token with a sid ends that session only", async () => {
	const rp = relyingParty();
	const response = await post(rp, claims({ sub: "u-alice", sid: "sid-laptop", events: { [event]: {} } }));
	assert.equal(response.status, 200, "a valid logout token is answered with 200 (Back-Channel Logout 1.0 section 2.8)");
	assert.deepEqual(ids(rp), ["s-2", "s-3"], "only the session named by sid ends (Back-Channel Logout 1.0 section 2.7)");
});

test("a logout token with only a sub ends every session of that user", async () => {
	const rp = relyingParty();
	await post(rp, claims({ sub: "u-alice", events: { [event]: {} } }));
	assert.deepEqual(ids(rp), ["s-3"], "with no sid, all sessions for the iss and sub end (Back-Channel Logout 1.0 section 2.4)");
});

test("an ID token sent to the logout endpoint is refused", async () => {
	const rp = relyingParty();
	const response = await post(rp, claims({ sub: "u-alice", nonce: "n-0S6_WzA2Mj" }), { alg: "ES256", typ: "JWT" });
	assert.equal(response.status, 400, "an ID token has no events claim, so it is not a logout token (Back-Channel Logout 1.0 section 2.6)");
	assert.equal(ids(rp).length, 3, "no session may end for a token that is not a logout token");
});

test("a token whose events claim lacks the logout member is refused", async () => {
	const rp = relyingParty();
	const response = await post(rp, claims({ sub: "u-alice", events: { "https://schemas.example.com/event/other": {} } }));
	assert.equal(response.status, 400, "the events claim must contain the back-channel logout member (Back-Channel Logout 1.0 section 2.6)");
	assert.equal(ids(rp).length, 3);
});

test("a logout token with a nonce is refused", async () => {
	const rp = relyingParty();
	const response = await post(rp, claims({ sub: "u-alice", nonce: "n-0S6_WzA2Mj", events: { [event]: {} } }));
	assert.equal(
		response.status,
		400,
		"a nonce claim must not be present, so that the token cannot pass as an ID token (Back-Channel Logout 1.0 section 2.4)",
	);
	assert.equal(ids(rp).length, 3);
});

test("regression check: a logout token with neither sub nor sid is refused", async () => {
	const rp = relyingParty();
	const response = await post(rp, claims({ events: { [event]: {} } }));
	assert.equal(response.status, 400, "a logout token must contain a sub or a sid (Back-Channel Logout 1.0 section 2.4)");
	assert.equal(ids(rp).length, 3);
});
