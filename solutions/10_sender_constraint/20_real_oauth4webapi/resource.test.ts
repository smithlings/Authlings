import assert from "node:assert/strict";
import { afterEach, beforeEach, mock, test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { ed25519KeyPair } from "#kit/keys.ts";
import {
	AUDIENCE,
	type Client,
	dpopRequest,
	ISSUER,
	newAuthorizationServer,
	newClient,
	ORIGIN,
	proof,
	publicJwk,
	T0,
	T0_SECONDS,
	thumbprint,
} from "../fixtures/dpop.ts";
import { createResource, type ReplayStore } from "./resource.ts";

export const shipped_failure = "an unbound access token must be refused when the API requires DPoP: pass requireDPoP: true";

const JWKS_URI = "https://auth.example.com/jwks";
const NONCE = "eyJ7S_zG.eyJH0-Z.HX4w-7v";

const clock = createClock(T0);

// oauth4webapi reads Date.now(), so the tests pin it to the same clock.
beforeEach(() => {
	clock.set(T0);
	mock.timers.enable({ apis: ["Date"], now: T0 });
});
afterEach(() => mock.timers.reset());

function at(ms: number): void {
	clock.set(ms);
	mock.timers.setTime(ms);
}

/** A store that remembers a key for ttlSeconds, answering true only when it stored it. */
function memoryStore(): ReplayStore {
	const entries = new Map<string, number>();
	return {
		setIfAbsent: async (key, ttlSeconds) => {
			if ((entries.get(key) ?? 0) > clock.now()) return false;
			entries.set(key, clock.now() + ttlSeconds * 1000);
			return true;
		},
	};
}

async function setup() {
	const as = await newAuthorizationServer(clock.now);
	const jwks = { keys: [{ ...(await publicJwk(as.keys.publicKey)), kid: "as-2027", alg: "ES256", use: "sig" }] };
	const handler = createResource({
		origin: ORIGIN,
		issuer: ISSUER,
		jwksUri: JWKS_URI,
		audience: AUDIENCE,
		fetch: async (input) => {
			assert.equal(String(input), JWKS_URI, "the only request the resource makes is for the issuer's JWKS");
			return Response.json(jwks);
		},
		store: memoryStore(),
		nonces: { issue: async () => NONCE, check: async (nonce) => nonce === NONCE },
	});
	return { as, handler, client: await newClient() };
}

async function call(handler: (request: Request) => Promise<Response>, request: Request): Promise<number> {
	return (await handler(request)).status;
}

test("an unbound access token must be refused when the API requires DPoP: pass requireDPoP: true", async () => {
	const { as, handler } = await setup();
	const unbound = await as.issue(undefined);
	const request = new Request(`${ORIGIN}/accounts/42`, { headers: { authorization: `Bearer ${unbound}` } });
	assert.equal(
		await call(handler, request),
		401,
		"an unbound access token must be refused when the API requires DPoP: pass requireDPoP: true, or a bearer token with no cnf passes (RFC 9449 section 7.2)",
	);
});

test("a proof signed with an algorithm outside signingAlgorithms is refused", async () => {
	const { as, handler } = await setup();
	const keys = await ed25519KeyPair();
	const jwk = await publicJwk(keys.publicKey);
	const edClient: Client = { keys, jwk, jkt: await thumbprint(jwk) };
	const token = await as.issue(edClient.jkt);
	const request = dpopRequest(token, await proof(edClient, { token, nonce: NONCE, header: { alg: "EdDSA" } }));
	assert.equal(await call(handler, request), 401, "the API advertises algs ES256, so it must refuse an EdDSA proof (RFC 9449 section 7.1)");
});

test("a proof made for another host is refused, whatever host the request claims", async () => {
	const { as, handler, client } = await setup();
	const token = await as.issue(client.jkt);
	const sent = await proof(client, { token, nonce: NONCE });
	assert.equal(await call(handler, dpopRequest(token, sent)), 200, "the genuine request reaches the resource");

	const forAnotherHost = await proof(client, { token, nonce: NONCE, htu: "https://photos.example.org/accounts/42" });
	const replayed = dpopRequest(token, forAnotherHost, { url: "https://photos.example.org/accounts/42" });
	assert.equal(
		await call(handler, replayed),
		401,
		"htu must be compared with the configured origin: build the Request the library sees from config.origin (RFC 9449 section 4.3 check 9)",
	);
});

test("a proof without the server's nonce gets a use_dpop_nonce challenge, and the retry works", async () => {
	const { as, handler, client } = await setup();
	const token = await as.issue(client.jkt);
	const first = await handler(dpopRequest(token, await proof(client, { token })));
	assert.equal(
		first.status,
		401,
		"the library never reads the nonce, so the caller must refuse a proof without one (RFC 9449 section 11.3)",
	);
	assert.match(
		first.headers.get("www-authenticate") ?? "",
		/error="use_dpop_nonce"/,
		"the challenge names use_dpop_nonce (RFC 9449 section 9)",
	);
	assert.equal(first.headers.get("dpop-nonce"), NONCE, "and carries the nonce to use");

	const wrong = await handler(dpopRequest(token, await proof(client, { token, nonce: "made-up" })));
	assert.equal(wrong.status, 401, "a nonce the server did not issue is refused");
	const retry = await handler(dpopRequest(token, await proof(client, { token, nonce: first.headers.get("dpop-nonce") ?? "" })));
	assert.equal(retry.status, 200, "the retry with the issued nonce is accepted");
});

test("the same proof sent twice is accepted once", async () => {
	const { as, handler, client } = await setup();
	const token = await as.issue(client.jkt);
	const sent = await proof(client, { token, nonce: NONCE });
	assert.equal(await call(handler, dpopRequest(token, sent)), 200);
	assert.equal(
		await call(handler, dpopRequest(token, sent)),
		401,
		"the library does not record the jti, so the caller must (RFC 9449 section 11.1)",
	);
});

test("a proof is remembered for as long as the library would still accept it", async () => {
	const { as, handler, client } = await setup();
	const token = await as.issue(client.jkt, { exp: T0_SECONDS + 3600 });
	// The library accepts an iat up to 300 s ahead, and then for 300 s more.
	const sent = await proof(client, { token, nonce: NONCE, iat: T0_SECONDS + 300 });
	assert.equal(await call(handler, dpopRequest(token, sent)), 200, "the library accepts a proof dated 300 s ahead");
	at(T0 + 600_000);
	assert.equal(
		await call(handler, dpopRequest(token, sent)),
		401,
		"the library still accepts this proof 600 s later, so the replay record must outlive it: the ttl is 601 s, longer than the 66 s of this chapter's own window",
	);
});

test("what the library already refuses stays refused", async () => {
	const { as, handler, client } = await setup();
	const thief = await newClient();
	const token = await as.issue(client.jkt);
	const stolen = dpopRequest(token, await proof(thief, { token, nonce: NONCE }));
	assert.equal(await call(handler, stolen), 401, "a proof from another key is refused (RFC 9449 section 6)");

	const bearer = new Request(`${ORIGIN}/accounts/42`, { headers: { authorization: `Bearer ${token}` } });
	assert.equal(await call(handler, bearer), 401, "a bound token sent as Bearer is refused (RFC 9449 section 7.2)");

	const getProof = await proof(client, { token, nonce: NONCE, htm: "GET" });
	assert.equal(
		await call(handler, dpopRequest(token, getProof, { method: "DELETE" })),
		401,
		"a GET proof does not authorize a DELETE (RFC 9449 section 4.3 check 8)",
	);

	const other = await as.issue(client.jkt);
	assert.equal(
		await call(handler, dpopRequest(other, await proof(client, { token, nonce: NONCE }))),
		401,
		"a proof made for another token is refused (RFC 9449 section 4.3 check 12)",
	);
});

test("a request with no credentials gets a bare challenge, and a good one is accepted", async () => {
	const { as, handler, client } = await setup();
	const bare = await handler(new Request(`${ORIGIN}/accounts/42`));
	assert.equal(bare.status, 401);
	assert.equal(
		bare.headers.get("www-authenticate"),
		'DPoP algs="ES256"',
		"no error code when no credentials were sent (RFC 6750 section 3.1)",
	);

	const token = await as.issue(client.jkt);
	const ok = await handler(dpopRequest(token, await proof(client, { token, nonce: NONCE })));
	assert.equal(ok.status, 200, "a bound token with a good proof, nonce and first use is accepted");
	assert.deepEqual(await ok.json(), { sub: "user-4417" });
});
