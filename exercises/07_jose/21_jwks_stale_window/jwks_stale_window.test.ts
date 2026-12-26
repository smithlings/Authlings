import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { start } from "../fixtures/tokens.ts";
import { createKeyCache, type Jwk, jwksCache } from "./jwks_stale_window.ts";

export const shipped_failure = "a removed key must stop being trusted when the stale window ends";

const leaked: Jwk = { kid: "key-2026-11", kty: "EC" };
const current: Jwk = { kid: "key-2026-12", kty: "EC" };

/** The issuer publishes both keys, removes the leaked one a second later, and then its JWKS endpoint goes down. */
function outage(): { find: (kid: string) => Promise<Jwk | undefined>; advance: (seconds: number) => void } {
	const clock = createClock(start);
	let published: readonly Jwk[] = [leaked, current];
	let up = true;
	const find = createKeyCache(
		async () => {
			if (!up) throw new Error("connect ETIMEDOUT");
			return published;
		},
		clock.now,
		jwksCache,
	);
	return {
		find: async (kid) => {
			const key = await find(kid);
			if (clock.now() === start) {
				clock.advance(1000);
				published = [current];
				up = false;
			}
			return key;
		},
		advance: (seconds) => clock.advance(seconds * 1000),
	};
}

test("a removed key must stop being trusted when the stale window ends", async () => {
	const { find, advance } = outage();
	assert.equal((await find(leaked.kid))?.kid, leaked.kid, "the key is trusted while the issuer publishes it");
	advance(Math.min(jwksCache.maxAgeSeconds + jwksCache.staleIfErrorSeconds + 1, 315_360_000));
	await assert.rejects(
		find(leaked.kid),
		"a removed key must stop being trusted when the stale window ends: the cache fails closed once it is older than max-age plus stale-if-error (RFC 5861 section 4)",
	);
});

test("during a short outage the cache still serves its keys", async () => {
	const { find, advance } = outage();
	await find(leaked.kid);
	advance(jwksCache.maxAgeSeconds + 1);
	assert.equal(
		(await find(current.kid))?.kid,
		current.kid,
		"inside the stale window a failed refetch is covered by the cached keys (RFC 5861 section 4)",
	);
});

test("the values are whole, positive seconds that fit in a day", () => {
	for (const [name, value] of Object.entries(jwksCache)) {
		assert.ok(
			Number.isInteger(value) && value > 0,
			`${name} must be a positive whole number of seconds (RFC 5861 section 4 delta-seconds), got ${value}`,
		);
	}
	assert.ok(
		jwksCache.maxAgeSeconds + jwksCache.staleIfErrorSeconds <= 86_400,
		"a key the issuer removed must be gone within a day, even while the endpoint is down",
	);
});
