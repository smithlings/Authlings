import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { newClient, proof, T0, T0_SECONDS } from "../fixtures/dpop.ts";
import { acceptProof, type ReplayStore } from "./order.ts";

export const shipped_failure = "a copy with a broken signature must not leave the jti burned";

function countingStore(): ReplayStore & { keys: Set<string> } {
	const keys = new Set<string>();
	return {
		keys,
		setIfAbsent: async (key) => {
			if (keys.has(key)) return false;
			keys.add(key);
			return true;
		},
	};
}

/** The same proof with its signature replaced, as an attacker who saw it can make. */
function breakSignature(jws: string): string {
	const [header, payload] = jws.split(".");
	return `${header}.${payload}.${Buffer.alloc(64, 7).toString("base64url")}`;
}

test("a copy with a broken signature must not leave the jti burned", async () => {
	const clock = createClock(T0);
	const store = countingStore();
	const victim = await newClient();
	const genuine = await proof(victim, { jti: "e1j3V_bKic8-LAEB" });

	await assert.rejects(acceptProof(breakSignature(genuine), store, clock.now), "a broken signature is refused");
	const claims = await acceptProof(genuine, store, clock.now).catch(() => undefined);
	assert.equal(
		claims?.jti,
		"e1j3V_bKic8-LAEB",
		"a copy with a broken signature must not leave the jti burned: the victim's genuine proof would be refused as a replay",
	);
});

test("proofs that fail any other check leave nothing in the store", async () => {
	const clock = createClock(T0);
	const store = countingStore();
	const client = await newClient();
	const stale = await proof(client, { iat: T0_SECONDS - 3600 });
	const early = await proof(client, { iat: T0_SECONDS + 3600 });
	const wrongType = await proof(client, { header: { typ: "JWT" } });
	for (const bad of [stale, early, wrongType, breakSignature(stale)]) await acceptProof(bad, store, clock.now).catch(() => undefined);
	assert.equal(store.keys.size, 0, "garbage must not fill the store: only a proof that passed every other check is recorded");
});

test("a proof is accepted once and refused the second time", async () => {
	const clock = createClock(T0);
	const store = countingStore();
	const client = await newClient();
	const once = await proof(client);
	await acceptProof(once, store, clock.now);
	await assert.rejects(acceptProof(once, store, clock.now), "the second copy is a replay (RFC 9449 section 11.1)");
});

test("another client's proof with the same jti does not burn this client's", async () => {
	const clock = createClock(T0);
	const store = countingStore();
	const [victim, attacker] = [await newClient(), await newClient()];
	await acceptProof(await proof(attacker, { jti: "e1j3V_bKic8-LAEB" }), store, clock.now);
	await acceptProof(await proof(victim, { jti: "e1j3V_bKic8-LAEB" }), store, clock.now);
});
