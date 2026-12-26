// The signature counter helps a relying party notice a cloned
// authenticator. A passkey that syncs between devices has no single
// counter, so it reports 0 on every sign-in, and 0 against a stored 0 is
// not a clone.
//
// Attack: a cloned security key keeps signing and repeats a count the
// original already used. WebAuthn Level 3 section 6.1.1: "If either is
// non-zero, and the new signCount value is less than or equal to the stored
// value, a cloned authenticator may exist".
//
//	return reported > stored ? "ok" : "clone suspected";
//
// TODO:
//  1. In checkSignCount, flag a clone only when either count is non-zero and
//     the reported count is not above the stored one.

export type CounterVerdict = "ok" | "clone suspected";

/** Compares the signCount an assertion reports with the one stored for the credential. */
export function checkSignCount(stored: number, reported: number): CounterVerdict {
	if ((stored !== 0 || reported !== 0) && reported <= stored) return "clone suspected";
	return "ok";
}
