// A proof is accepted only shortly after it was made, so a captured one
// stops working soon. `iat` is the client's clock, so the window has two
// edges: how old a proof may be, and how far ahead of the server a client
// clock may run. This chapter's policy: 60 seconds old, 5 seconds ahead.
//
// Attack: a proof dated tomorrow, signed today and carried off the machine
// that holds the key, is accepted when tomorrow comes (RFC 9449 section
// 11.2). Section 11.1: "servers MUST only accept DPoP proofs for a limited
// time after their creation"; a server "MAY accept DPoP proofs that carry an
// iat time in the reasonably near future (on the order of seconds or
// minutes)."
//
//	const ageSeconds = now() / 1000 - iat;  // negative when iat is ahead
//
// TODO:
//  1. Add FUTURE_SKEW_SECONDS = 5 below, and in checkIat also refuse an iat
//     more than that many seconds ahead of the server's clock.
const MAX_AGE_SECONDS = 60;
const FUTURE_SKEW_SECONDS = 5;

export function checkIat(iat: unknown, now: () => number): void {
	if (typeof iat !== "number" || !Number.isFinite(iat)) throw new Error("DPoP proof iat is missing or not a number");
	const ageSeconds = now() / 1000 - iat;
	if (ageSeconds > MAX_AGE_SECONDS) throw new Error("DPoP proof is too old");
	if (-ageSeconds > FUTURE_SKEW_SECONDS) throw new Error("DPoP proof iat is in the future");
}
