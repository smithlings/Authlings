// The `jwk` in a proof header is the client's public key. A client that puts
// its private key there has published it: every proxy and log that keeps
// the DPoP header can now sign proofs as that client. Copying out the public
// members and carrying on hides the leak and keeps the client "working".
//
// Attack: a buggy client exports the whole key pair into the header; anyone
// who reads one request log line can sign proofs as that client. RFC 9449
// section 4.2: the jwk "MUST NOT contain a private key"; section 4.3 check 7.
// Private members (RFC 7518 section 6): d, p, q, dp, dq, qi, oth, and k for
// a symmetric key.
//
//	"d" in jwk  // true for a private EC, OKP or RSA key
//
// TODO:
//  1. In publicKeyOf, refuse a jwk that has any private member instead of
//     copying the public ones out of it.
import type { webcrypto } from "node:crypto";

type Json = Record<string, unknown>;

const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/** The P-256 public key to verify a proof with, from its header. */
export function publicKeyOf(header: Json): webcrypto.JsonWebKey {
	const jwk = header.jwk;
	if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk)) throw new Error("DPoP proof has no jwk header");
	const { kty, crv, x, y } = jwk as Json;
	if (PRIVATE_MEMBERS.some((member) => member in jwk)) throw new Error("DPoP proof jwk must not contain a private key");
	if (kty !== "EC" || crv !== "P-256" || typeof x !== "string" || typeof y !== "string")
		throw new Error("DPoP proof jwk is not a P-256 key");
	return { kty, crv, x, y };
}

/** Checks the proof's header and signature, and returns its claims. */
export async function readProof(proof: string): Promise<Json> {
	const [rawHeader = "", rawPayload = "", rawSignature = ""] = proof.split(".");
	const header = JSON.parse(Buffer.from(rawHeader, "base64url").toString("utf8")) as Json;
	if (header.typ !== "dpop+jwt" || header.alg !== "ES256") throw new Error("DPoP proof typ or alg refused");

	const key = await crypto.subtle.importKey("jwk", publicKeyOf(header), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
	const signed = new TextEncoder().encode(`${rawHeader}.${rawPayload}`);
	const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, Buffer.from(rawSignature, "base64url"), signed);
	if (!ok) throw new Error("DPoP proof signature does not verify");
	return JSON.parse(Buffer.from(rawPayload, "base64url").toString("utf8")) as Json;
}
