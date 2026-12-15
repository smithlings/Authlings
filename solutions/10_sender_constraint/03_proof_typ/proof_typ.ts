// A DPoP proof is a JWT the client signs with its own key, and the client
// may sign other JWTs with that key too. `typ` says which kind of JWT this
// is, so one signed for another protocol cannot pass as a proof.
//
// Attack: cross-JWT confusion (RFC 8725 section 2.8). The client's key also
// signs JWTs for another protocol, and one whose claims happen to fit is
// presented as a proof. RFC 9449 section 4.3, check 4: "The typ JOSE Header
// Parameter has the value dpop+jwt."
//
//	if (header.alg !== "ES256") throw new Error("alg is not allowed");
//
// TODO:
//  1. In readProof, refuse a proof whose header typ is not "dpop+jwt".
import type { webcrypto } from "node:crypto";

type Json = Record<string, unknown>;

function decode(segment: string): Json {
	const value: unknown = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
	if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("not a JSON object");
	return value as Json;
}

/** Checks the proof's header and signature, and returns its claims. */
export async function readProof(proof: string): Promise<Json> {
	const [rawHeader, rawPayload, rawSignature, ...rest] = proof.split(".");
	if (rawHeader === undefined || rawPayload === undefined || rawSignature === undefined || rest.length > 0) {
		throw new Error("a DPoP proof is a compact JWS");
	}
	const header = decode(rawHeader);
	if (header.typ !== "dpop+jwt") throw new Error("DPoP proof typ must be dpop+jwt");
	if (header.alg !== "ES256") throw new Error("DPoP proof alg is not allowed");
	const jwk = header.jwk;
	if (typeof jwk !== "object" || jwk === null) throw new Error("DPoP proof has no jwk header");

	const key = await crypto.subtle.importKey("jwk", jwk as webcrypto.JsonWebKey, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
	const signed = new TextEncoder().encode(`${rawHeader}.${rawPayload}`);
	const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, Buffer.from(rawSignature, "base64url"), signed);
	if (!ok) throw new Error("DPoP proof signature does not verify");
	return decode(rawPayload);
}
