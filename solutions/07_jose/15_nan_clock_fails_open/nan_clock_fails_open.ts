// Every comparison with NaN is false, so "if now >= exp, refuse" never
// refuses when the clock, or the claim, is NaN: the check fails open. A
// clock that returns NaN (a failed read, a parse of undefined) or a claim
// that is NaN or Infinity turns "expired" into "valid forever". RFC 7519
// section 4.1.4: "the current date/time MUST be before the expiration
// date/time listed in the "exp" claim". Accept only when that is true of
// finite numbers.
//
//	Number.isFinite(Number.NaN); // false, and typeof NaN is "number"
//
// TODO:
//  1. Refuse when the clock or any time claim is not a finite number.

import type { Json } from "../fixtures/tokens.ts";

function isTime(value: unknown): value is number {
	return typeof value === "number" && Number.isFinite(value);
}

export function isCurrent(claims: Json, now: () => number): boolean {
	const t = now() / 1000;
	const { exp, nbf } = claims;
	if (!isTime(t) || !isTime(exp) || t >= exp) return false;
	if (nbf !== undefined && (!isTime(nbf) || t < nbf)) return false;
	return true;
}
