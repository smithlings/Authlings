// I AM NOT DONE

// A token is current when exp is still ahead and nbf and iat are behind,
// give or take a little for clocks that disagree. A NumericDate counts
// seconds and JavaScript clocks count milliseconds, so a leeway written in
// one unit and compared in the other refuses tokens that are still valid or
// accepts ones that expired hours ago. RFC 7519 section 4.1.4: "Implementers
// MAY provide for some small leeway, usually no more than a few minutes, to
// account for clock skew."
//
//	const seconds = Math.floor(milliseconds / 1000);
//
// TODO:
//  1. Give LEEWAY in seconds, the unit exp, nbf and iat use. One minute.

import type { Json } from "../fixtures/tokens.ts";

// One minute of leeway.
const LEEWAY = 60 * 1000;

export function isCurrent(claims: Json, now: () => number): boolean {
	const t = Math.floor(now() / 1000);
	const { exp, nbf, iat } = claims;
	if (typeof exp !== "number" || t >= exp + LEEWAY) return false;
	if (typeof nbf === "number" && t < nbf - LEEWAY) return false;
	if (typeof iat === "number" && t < iat - LEEWAY) return false;
	return true;
}
