// I AM NOT DONE

// A verifier caches the issuer's JWK Set. When a refetch fails, the cache can
// keep serving the old keys: RFC 5861 section 4 defines this as
// stale-if-error: "when an error is encountered, a cached stale response MAY
// be used to satisfy the request". With no limit, a key the issuer removed
// because it leaked stays trusted for as long as the endpoint stays down, and
// an attacker who can block the endpoint decides how long that is. Choose
// both values as whole seconds, as stale-if-error's delta-seconds are, so
// that the cache survives a short outage and stops trusting a removed key
// within a day (maxAgeSeconds plus staleIfErrorSeconds at most 86400).
//
//	export const jwksCache = { maxAgeSeconds: 300, staleIfErrorSeconds: 7200 };
//
// TODO:
//  1. Choose finite, positive maxAgeSeconds and staleIfErrorSeconds in
//     jwksCache. The test rotates a key out during an outage and probes
//     the cache before and after the window.

export interface Policy {
	maxAgeSeconds: number;
	staleIfErrorSeconds: number;
}

export const jwksCache: Policy = { maxAgeSeconds: 600, staleIfErrorSeconds: Number.POSITIVE_INFINITY };

export interface Jwk {
	kid: string;
	kty: string;
}

/** Serves keys from the cache, refetching once they are older than maxAgeSeconds. Do not edit it. */
export function createKeyCache(fetchKeys: () => Promise<readonly Jwk[]>, now: () => number, policy: Policy) {
	let keys: readonly Jwk[] = [];
	let fetchedAt = Number.NEGATIVE_INFINITY;
	return async function find(kid: string): Promise<Jwk | undefined> {
		const age = now() - fetchedAt;
		if (age >= policy.maxAgeSeconds * 1000) {
			try {
				keys = await fetchKeys();
				fetchedAt = now();
			} catch (error) {
				if (age >= (policy.maxAgeSeconds + policy.staleIfErrorSeconds) * 1000) throw error;
			}
		}
		return keys.find((key) => key.kid === kid);
	};
}
