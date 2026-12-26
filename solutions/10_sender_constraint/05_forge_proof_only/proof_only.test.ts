import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { es256KeyPair } from "#kit/keys.ts";
import { AUDIENCE, dpopRequest, ISSUER, newAuthorizationServer, newClient, ORIGIN, proof, T0, T0_SECONDS } from "../fixtures/dpop.ts";
import { forgeRequest, verifyRequest } from "./proof_only.ts";

export const shipped_failure = "a proof signed by the attacker's own key must pass this verifier";

async function setup(): Promise<{ resource: Parameters<typeof verifyRequest>[1]; stolen: string }> {
	const clock = createClock(T0);
	const as = await newAuthorizationServer(clock.now);
	const victim = await newClient();
	const stolen = await as.issue(victim.jkt);
	return { resource: { origin: ORIGIN, audience: AUDIENCE, issuer: ISSUER, issuerKey: as.keys.publicKey, now: clock.now }, stolen };
}

test("a stolen bound token with a proof from the thief's own key gets through a proof-only verifier", async () => {
	const { resource, stolen } = await setup();
	const attacker = await es256KeyPair();
	const forged = await forgeRequest(stolen, attacker, `${ORIGIN}/accounts/42`, T0_SECONDS);
	const claims = await verifyRequest(forged, resource).catch(() => undefined);
	assert.equal(
		claims?.sub,
		"user-4417",
		"a proof signed by the attacker's own key must pass this verifier: it never compares the proof key with cnf.jkt (RFC 9449 section 6)",
	);
});

test("the victim's own request passes too, which is why tests that only send valid requests miss the hole", async () => {
	const { resource } = await setup();
	const as = await newAuthorizationServer(resource.now);
	const victim = await newClient();
	const token = await as.issue(victim.jkt);
	const claims = await verifyRequest(dpopRequest(token, await proof(victim, { token })), { ...resource, issuerKey: as.keys.publicKey });
	assert.equal(claims.sub, "user-4417");
});
