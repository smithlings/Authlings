// An issuer adds a key to its JWK Set before it signs with it, so a verifier
// that meets an unknown kid should refetch. A token with a made-up kid is
// free for an attacker to send, so a verifier that refetches on every miss
// turns each request into a request to the issuer. OpenID Connect Core
// section 10.1.1: "The verifier knows to go back to the jwks_uri location to
// re-retrieve the keys when it sees an unfamiliar kid value." jose's
// createRemoteJWKSet bounds this: an unmatched key triggers another fetch
// "only when cooldownDuration has elapsed since the last successful fetch".
//
//	now() - fetchedAt >= COOLDOWN_MS;
//
// TODO:
//  1. Refetch for an unknown kid only when COOLDOWN_MS has passed since the
//     last fetch. Add the COOLDOWN_MS constant, 30 seconds.

export interface Jwk {
	kid: string;
	kty: string;
}

const MAX_AGE_MS = 600_000;
const COOLDOWN_MS = 30_000;

export function createJwksCache(
	fetchKeys: () => Promise<readonly Jwk[]>,
	now: () => number,
): { find: (kid: string) => Promise<Jwk | undefined> } {
	let keys: readonly Jwk[] = [];
	let fetchedAt = Number.NEGATIVE_INFINITY;
	async function load(): Promise<void> {
		keys = await fetchKeys();
		fetchedAt = now();
	}
	return {
		async find(kid) {
			if (now() - fetchedAt >= MAX_AGE_MS) await load();
			let key = keys.find((candidate) => candidate.kid === kid);
			if (key === undefined && now() - fetchedAt >= COOLDOWN_MS) {
				await load();
				key = keys.find((candidate) => candidate.kid === kid);
			}
			return key;
		},
	};
}
