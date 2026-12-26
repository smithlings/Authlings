import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { start } from "../fixtures/tokens.ts";
import { createJwksCache, type Jwk } from "./jwks_unknown_kid_cooldown.ts";

export const shipped_failure = "one refetch per cooldown";

function issuer(): { published: Jwk[]; fetches: () => number; fetchKeys: () => Promise<readonly Jwk[]> } {
	const published: Jwk[] = [{ kid: "key-1", kty: "EC" }];
	let count = 0;
	return {
		published,
		fetches: () => count,
		fetchKeys: async () => {
			count += 1;
			return [...published];
		},
	};
}

test("a flood of unknown kids causes one refetch per cooldown", async () => {
	const clock = createClock(start);
	const { fetches, fetchKeys } = issuer();
	const cache = createJwksCache(fetchKeys, clock.now);
	for (let i = 0; i < 100; i++) await cache.find(`random-${i}`);
	assert.equal(
		fetches(),
		1,
		"one refetch per cooldown: 100 tokens with unknown kids may cost the issuer one fetch, not one each (OpenID Connect Core section 10.1.1)",
	);
	clock.advance(30_000);
	for (let i = 0; i < 100; i++) await cache.find(`random-${i}`);
	assert.equal(fetches(), 2, "after the cooldown one more refetch is allowed");
});

test("a key the issuer adds is found after the cooldown", async () => {
	const clock = createClock(start);
	const { published, fetches, fetchKeys } = issuer();
	const cache = createJwksCache(fetchKeys, clock.now);
	assert.equal((await cache.find("key-1"))?.kid, "key-1", "a known kid is served");
	published.push({ kid: "key-2", kty: "EC" });
	assert.equal(await cache.find("key-2"), undefined, "inside the cooldown the new key is not fetched yet");
	clock.advance(30_000);
	assert.equal((await cache.find("key-2"))?.kid, "key-2", "after the cooldown the unknown kid triggers a refetch that finds it");
	assert.equal(fetches(), 2);
});

test("known kids never cause a fetch after the first", async () => {
	const clock = createClock(start);
	const { fetches, fetchKeys } = issuer();
	const cache = createJwksCache(fetchKeys, clock.now);
	for (let i = 0; i < 20; i++) await cache.find("key-1");
	assert.equal(fetches(), 1, "the cache serves keys it has until they are older than the maximum age");
});
