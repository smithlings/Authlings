// A valid signature only vouches for the components it lists. A signature
// over date and host verifies on a request that was never meant to delete
// anything, and one over an empty list verifies on any message. The verifier
// has to require the components it acts on. RFC 9421 section 7.2.1: "The
// verifier should only trust message components that have been signed." and
// section 3.2.1: an application's requirements "MUST" be enforced "during the
// signature verification process".
//
//	["@method", "@path"].every((name) => covered.includes(name)); // false when one is missing
//
// TODO:
//  1. Refuse a signature whose covered components do not include every name
//     in policy.required, even when the signature is valid.
import { parseSignature, parseSignatureInput, signatureBase } from "../message_signatures/http_signature.ts";

export interface Policy {
	keyid: string;
	required: readonly string[];
}

export async function verifyRequest(request: Request, key: CryptoKey, policy: Policy): Promise<boolean> {
	const input = parseSignatureInput(request.headers.get("signature-input"));
	if (!input || input.params.keyid !== policy.keyid) return false;
	if (!policy.required.every((name) => input.components.includes(name))) return false;
	const signature = parseSignature(request.headers.get("signature"), input.label);
	const base = signatureBase(request, input);
	if (!signature || base === undefined) return false;
	return crypto.subtle.verify("HMAC", key, signature, new TextEncoder().encode(base));
}
