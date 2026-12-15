import assert from "node:assert/strict";
import { test } from "node:test";
import { es256KeyPair } from "#kit/keys.ts";
import { type Json, signJws } from "../jws/jws.ts";
import { type App, createApp } from "./session_revoked.ts";

export const shipped_failure = "a session revoked by the IdP must be refused on the next request";

const issuer = "https://idp.example.com/123456789/";
const audience = "https://sp.example.com/caep";
const sessionRevoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";

async function setup(): Promise<{ app: App; handle: (request: Request) => Promise<Response>; signing: CryptoKey; other: CryptoKey }> {
	const idp = await es256KeyPair();
	const other = await es256KeyPair();
	const app: App = {
		issuer,
		audience,
		transmitterKey: idp.publicKey,
		sessions: new Map([
			["sid-4821", "user-4821"],
			["sid-7310", "user-7310"],
		]),
		revoked: new Set(),
	};
	return { app, handle: createApp(app), signing: idp.privateKey, other: other.privateKey };
}

// CAEP 1.0 section 3.1.2, Figure 3: required claims and an opaque session subject.
function sessionRevokedSet(sessionId: string, extra: Json = {}): Json {
	return {
		iss: issuer,
		jti: crypto.randomUUID(),
		iat: 1_800_000_000,
		aud: audience,
		sub_id: { format: "opaque", id: sessionId },
		events: { [sessionRevoked]: { event_timestamp: 1_800_000_000 } },
		...extra,
	};
}

function deliver(token: string): Request {
	return new Request("https://sp.example.com/ssf/events", {
		method: "POST",
		headers: { "content-type": "application/secevent+jwt" },
		body: token,
	});
}

function apiCall(sessionId: string): Request {
	return new Request("https://sp.example.com/api/profile", { headers: { cookie: `sid=${sessionId}` } });
}

test("a session revoked by the IdP is refused on the next request", async () => {
	const { handle, signing } = await setup();
	assert.equal((await handle(apiCall("sid-4821"))).status, 200, "the session works before the event");
	const delivered = await handle(deliver(await signJws({ typ: "secevent+jwt" }, sessionRevokedSet("sid-4821"), signing)));
	assert.equal(delivered.status, 202, "the receiver accepts a valid SET");
	assert.equal(
		(await handle(apiCall("sid-4821"))).status,
		401,
		"a session revoked by the IdP must be refused on the next request (CAEP 1.0 section 3.1)",
	);
});

test("regression check: revoking one session leaves the others alone", async () => {
	const { handle, signing } = await setup();
	await handle(deliver(await signJws({ typ: "secevent+jwt" }, sessionRevokedSet("sid-4821"), signing)));
	assert.equal((await handle(apiCall("sid-7310"))).status, 200, "the other user's session still works");
});

test("regression check: a SET signed by another key revokes nothing", async () => {
	const { app, handle, other } = await setup();
	const response = await handle(deliver(await signJws({ typ: "secevent+jwt" }, sessionRevokedSet("sid-4821"), other)));
	assert.equal(response.status, 400, "a SET that does not verify against the transmitter's key is refused");
	assert.equal(app.revoked.size, 0, "so nobody else can log your users out");
});

test("regression check: a SET with the wrong typ, a sub or an exp is refused", async () => {
	const { app, handle, signing } = await setup();
	const cases: [string, Json, Json][] = [
		["an ID token typ (SSF 1.0 section 4.1.1)", { typ: "JWT" }, sessionRevokedSet("sid-4821")],
		["a sub claim (SSF 1.0 section 4.1.2)", { typ: "secevent+jwt" }, sessionRevokedSet("sid-4821", { sub: "user-4821" })],
		["an exp claim (SSF 1.0 section 4.1.7)", { typ: "secevent+jwt" }, sessionRevokedSet("sid-4821", { exp: 1_900_000_000 })],
		["another audience", { typ: "secevent+jwt" }, sessionRevokedSet("sid-4821", { aud: "https://other.example.org/caep" })],
	];
	for (const [name, header, payload] of cases) {
		assert.equal((await handle(deliver(await signJws(header, payload, signing)))).status, 400, `a SET with ${name} is refused`);
	}
	assert.equal(app.revoked.size, 0, "no refused SET revokes a session");
});
