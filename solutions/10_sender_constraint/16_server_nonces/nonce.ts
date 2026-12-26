// A server nonce makes a client ask the server for something to put in the
// proof, so a proof cannot be made far ahead of its use. A stateless nonce
// is the second it was issued, then an HMAC of the origin and that second.
// The MAC proves the server issued it; only an age check makes it expire.
//
// Attack: a client-side script collects one nonce and pre-generates proofs
// for days (RFC 9449 section 11.2: "An attacker in control of the client can
// pre-generate DPoP proofs for specific endpoints arbitrarily far into the
// future"). Section 11.3: "A server MUST NOT accept any DPoP proofs without
// the nonce claim when a DPoP nonce has been provided to the client."
//
//	crypto.subtle.verify("HMAC", key, mac, new TextEncoder().encode(message))
//
// TODO:
//  1. Add NONCE_MAX_AGE_SECONDS = 60 below. In checkNonce, refuse a nonce
//     issued more than that many seconds ago, and one dated in the future.
const NONCE_MAX_AGE_SECONDS = 60;
const SHAPE = /^(\d{1,12})\.([A-Za-z0-9_-]{43})$/;

function message(origin: string, second: number): Uint8Array<ArrayBuffer> {
	return new TextEncoder().encode(`dpop-nonce\n${origin}\n${second}`);
}

/** A nonce for proofs sent to origin, valid from now. */
export async function issueNonce(key: CryptoKey, origin: string, now: () => number): Promise<string> {
	const second = Math.floor(now() / 1000);
	const mac = await crypto.subtle.sign("HMAC", key, message(origin, second));
	return `${second}.${Buffer.from(mac).toString("base64url")}`;
}

/** True when nonce is a recent nonce this server issued for this origin. */
export async function checkNonce(nonce: unknown, key: CryptoKey, origin: string, now: () => number): Promise<boolean> {
	const match = typeof nonce === "string" ? SHAPE.exec(nonce) : null;
	if (match === null) return false;
	const second = Number(match[1]);
	const mac = Buffer.from(match[2] ?? "", "base64url");
	if (!(await crypto.subtle.verify("HMAC", key, mac, message(origin, second)))) return false;
	const age = Math.floor(now() / 1000) - second;
	return age >= 0 && age <= NONCE_MAX_AGE_SECONDS;
}
