import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { hs256Key } from "#kit/keys.ts";
import {
	AUDIENCE,
	type Client,
	dpopRequest,
	ISSUER,
	newAuthorizationServer,
	newClient,
	ORIGIN,
	proof,
	T0,
	T0_SECONDS,
} from "../fixtures/dpop.ts";
import { type Config, createServer, issueNonce, type ReplayStore } from "./server.ts";

export const shipped_failure = "a proof without a nonce must get 401 use_dpop_nonce";

function memoryStore(now: () => number): ReplayStore {
	const entries = new Map<string, number>();
	return {
		setIfAbsent: async (key, ttlSeconds) => {
			if ((entries.get(key) ?? 0) > now()) return false;
			entries.set(key, now() + ttlSeconds * 1000);
			return true;
		},
	};
}

async function setup() {
	const clock = createClock(T0);
	const as = await newAuthorizationServer(clock.now);
	const config: Config = {
		origin: ORIGIN,
		issuer: ISSUER,
		audience: AUDIENCE,
		issuerKey: as.keys.publicKey,
		nonceKey: await hs256Key(),
		store: memoryStore(clock.now),
		now: clock.now,
	};
	const client = await newClient();
	const token = await as.issue(client.jkt);
	const nonce = await issueNonce(config);
	return { clock, as, config, client, token, nonce, server: createServer(config) };
}

async function status(server: (request: Request) => Promise<Response>, request: Request): Promise<number> {
	return (await server(request)).status;
}

test("a proof without a nonce must get 401 use_dpop_nonce with a nonce to retry with", async () => {
	const { server, client, token } = await setup();
	const first = await server(dpopRequest(token, await proof(client, { token })));
	assert.equal(first.status, 401, "a proof without the server's nonce is refused (RFC 9449 section 11.3)");
	assert.match(
		first.headers.get("www-authenticate") ?? "",
		/error="use_dpop_nonce"/,
		"a proof without a nonce must get 401 use_dpop_nonce so that the client knows to retry (RFC 9449 section 9)",
	);
	const nonce = first.headers.get("dpop-nonce");
	assert.ok(nonce, "the challenge carries the nonce to use in a DPoP-Nonce header (RFC 9449 section 9)");
	assert.equal(first.headers.get("cache-control"), "no-store", "a nonce challenge must not be cached");
	assert.equal(
		await status(server, dpopRequest(token, await proof(client, { token, nonce }))),
		200,
		"the retry with the issued nonce is accepted",
	);
});

test("a stale nonce gets a new one", async () => {
	const { server, clock, client, token, nonce } = await setup();
	clock.advance(61_000);
	const response = await server(dpopRequest(token, await proof(client, { token, nonce, iat: T0_SECONDS + 61 })));
	assert.equal(response.status, 401, "a nonce older than 60 seconds is refused (RFC 9449 section 11.2)");
	assert.match(
		response.headers.get("www-authenticate") ?? "",
		/use_dpop_nonce/,
		"a stale nonce is answered like a missing one: with a fresh nonce to retry",
	);
	assert.ok(response.headers.get("dpop-nonce"), "and the fresh nonce");
});

test("a valid DPoP request is served, and no credentials get a bare challenge", async () => {
	const { server, client, token, nonce } = await setup();
	const ok = await server(dpopRequest(token, await proof(client, { token, nonce })));
	assert.equal(ok.status, 200);
	assert.deepEqual(await ok.json(), { sub: "user-4417" });
	const bare = await server(new Request(`${ORIGIN}/accounts/42`));
	assert.equal(bare.status, 401);
	assert.equal(
		bare.headers.get("www-authenticate"),
		'DPoP algs="ES256"',
		"no error code when no credentials were sent (RFC 6750 section 3.1)",
	);
});

test("the Authorization header is one Bearer or DPoP token", async () => {
	const { server, client, token, nonce } = await setup();
	const sent = await proof(client, { token, nonce });
	const twice = dpopRequest(token, sent, { headers: [["authorization", `DPoP ${token}`]] });
	assert.equal(await status(server, twice), 401, "two Authorization headers are ambiguous: refuse (RFC 9110 section 5.3)");
	assert.equal(
		await status(server, new Request(`${ORIGIN}/accounts/42`, { headers: { authorization: "Basic dXNlcjpwYXNz" } })),
		401,
		"another scheme is refused",
	);
});

test("the access token is checked: type, algorithm, issuer, audience, expiry", async () => {
	const { as, server, client, nonce } = await setup();
	const variants: [string, Promise<string>][] = [
		["typ JWT", as.issue(client.jkt, {}, { typ: "JWT" })],
		["alg RS256 claimed", as.issue(client.jkt, {}, { alg: "RS256" })],
		["another issuer", as.issue(client.jkt, { iss: "https://auth.example.org" })],
		["another audience", as.issue(client.jkt, { aud: "https://photos.example.org" })],
		["expired", as.issue(client.jkt, { exp: T0_SECONDS - 1 })],
	];
	for (const [label, pending] of variants) {
		const token = await pending;
		assert.equal(
			await status(server, dpopRequest(token, await proof(client, { token, nonce }))),
			401,
			`${label} must be refused (RFC 9068 section 4)`,
		);
	}
});

test("the proof is checked against the token, the request and the clock", async () => {
	const { server, client, token, nonce } = await setup();
	const thief: Client = await newClient();
	const attacks: [string, Promise<Request>][] = [
		["a thief's key", proof(thief, { token, nonce }).then((p) => dpopRequest(token, p))],
		["typ JWT", proof(client, { token, nonce, header: { typ: "JWT" } }).then((p) => dpopRequest(token, p))],
		["a GET proof for DELETE", proof(client, { token, nonce }).then((p) => dpopRequest(token, p, { method: "DELETE" }))],
		[
			"another host in the URL",
			proof(client, { token, nonce, htu: "https://photos.example.org/accounts/42" }).then((p) =>
				dpopRequest(token, p, { url: "https://photos.example.org/accounts/42" }),
			),
		],
		["a prefix path", proof(client, { token, nonce, htu: `${ORIGIN}/accounts/4` }).then((p) => dpopRequest(token, p))],
		["no ath", proof(client, { nonce }).then((p) => dpopRequest(token, p))],
		["a proof dated tomorrow", proof(client, { token, nonce, iat: T0_SECONDS + 86_400 }).then((p) => dpopRequest(token, p))],
		["a proof 61 seconds old", proof(client, { token, nonce, iat: T0_SECONDS - 61 }).then((p) => dpopRequest(token, p))],
	];
	for (const [label, pending] of attacks)
		assert.equal(await status(server, await pending), 401, `${label} must be refused (RFC 9449 section 4.3)`);
});

test("a private key in the proof header is refused", async () => {
	const { server, client, token, nonce } = await setup();
	const d = (await crypto.subtle.exportKey("jwk", client.keys.privateKey)).d;
	const leaky = await proof(client, { token, nonce, header: { jwk: { ...client.jwk, d } } });
	assert.equal(
		await status(server, dpopRequest(token, leaky)),
		401,
		"a jwk with d must be refused outright (RFC 9449 section 4.3 check 7)",
	);
});

test("an unbound token is served as a bearer token, and a bound one is not", async () => {
	const { as, server, client, token, nonce } = await setup();
	const unbound = await as.issue(undefined);
	assert.equal(
		await status(server, new Request(`${ORIGIN}/accounts/42`, { headers: { authorization: `Bearer ${unbound}` } })),
		200,
		"a token with no cnf is a plain bearer token",
	);
	for (const scheme of ["Bearer", "bearer", "BEARER"]) {
		assert.equal(
			await status(server, new Request(`${ORIGIN}/accounts/42`, { headers: { authorization: `${scheme} ${token}` } })),
			401,
			`${scheme}: a DPoP-bound token must not work as a bearer token (RFC 9449 section 7.2)`,
		);
	}
	const proofOfUnbound = await proof(client, { token: unbound, nonce });
	assert.equal(
		await status(server, dpopRequest(unbound, proofOfUnbound)),
		401,
		"an unbound token under the DPoP scheme has no key to compare (RFC 9449 section 6)",
	);
});

test("a proof is accepted once, even when two copies arrive together", async () => {
	const { server, client, token, nonce } = await setup();
	const sent = await proof(client, { token, nonce });
	const results = await Promise.all([status(server, dpopRequest(token, sent)), status(server, dpopRequest(token, sent))]);
	assert.deepEqual(results.toSorted(), [200, 401], "only one of two concurrent copies is served (RFC 9449 section 11.1)");
});

test("a copy with a broken signature does not burn the genuine proof", async () => {
	const { server, client, token, nonce } = await setup();
	const genuine = await proof(client, { token, nonce });
	const [header, payload] = genuine.split(".");
	const forged = `${header}.${payload}.${Buffer.alloc(64, 7).toString("base64url")}`;
	assert.equal(await status(server, dpopRequest(token, forged)), 401, "the forged copy is refused");
	assert.equal(
		await status(server, dpopRequest(token, genuine)),
		200,
		"the replay record is written last, so the genuine proof is still accepted",
	);
});

test("when the replay store is down nothing is served", async () => {
	const { config, client, token, nonce } = await setup();
	const down = createServer({
		...config,
		store: {
			setIfAbsent: async () => {
				throw new Error("connect ECONNREFUSED");
			},
		},
	});
	const response = await down(dpopRequest(token, await proof(client, { token, nonce })));
	assert.ok(response.status >= 500, "a check that could not run has not succeeded (RFC 9449 section 7.1)");
});
