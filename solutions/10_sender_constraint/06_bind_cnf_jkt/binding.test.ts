import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import {
	AUDIENCE,
	type AuthorizationServer,
	dpopRequest,
	ISSUER,
	newAuthorizationServer,
	newClient,
	ORIGIN,
	proof,
	T0,
} from "../fixtures/dpop.ts";
import { type Resource, verifyRequest } from "./binding.ts";

export const shipped_failure = "a proof from a key other than cnf.jkt must be refused";

async function setup(): Promise<{ as: AuthorizationServer; resource: Resource }> {
	const clock = createClock(T0);
	const as = await newAuthorizationServer(clock.now);
	return { as, resource: { origin: ORIGIN, audience: AUDIENCE, issuer: ISSUER, issuerKey: as.keys.publicKey, now: clock.now } };
}

test("a stolen token with a proof from the thief's own key is refused", async () => {
	const { as, resource } = await setup();
	const [victim, thief] = [await newClient(), await newClient()];
	const stolen = await as.issue(victim.jkt);
	await assert.rejects(
		verifyRequest(dpopRequest(stolen, await proof(thief, { token: stolen })), resource),
		"a proof from a key other than cnf.jkt must be refused (RFC 9449 section 6)",
	);
});

test("a token with no cnf.jkt is refused under the DPoP scheme", async () => {
	const { as, resource } = await setup();
	const client = await newClient();
	const unbound = await as.issue(undefined);
	await assert.rejects(
		verifyRequest(dpopRequest(unbound, await proof(client, { token: unbound })), resource),
		"an unbound token must not pass as DPoP: there is no key to compare (RFC 9449 section 7.1)",
	);
});

test("a token whose cnf.jkt is the thumbprint of the proof key is accepted", async () => {
	const { as, resource } = await setup();
	const client = await newClient();
	const token = await as.issue(client.jkt);
	const claims = await verifyRequest(dpopRequest(token, await proof(client, { token })), resource);
	assert.equal(claims.sub, "user-4417", "the client that holds the bound key must be let in");
});
