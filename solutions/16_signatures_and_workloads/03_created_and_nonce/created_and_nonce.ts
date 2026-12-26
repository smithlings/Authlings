// A signature stays valid until someone says otherwise, so a captured
// request can be sent again. "created" lets the verifier refuse old
// signatures, and "nonce" lets it refuse a repeat inside the window. The
// nonce has to be recorded, or the check never fires. RFC 9421 section 7.2.2:
// "the signature can use the nonce signature parameter to provide a
// per-message unique value to allow the verifier to detect replay of the
// signature itself if a nonce value is repeated."
//
//	const seen = new Set<string>();
//	if (seen.has(id)) refuse(); else seen.add(id);
//
// TODO:
//  1. Remember the nonce of a request that passed every other check, so the
//     same keyid and nonce are refused the second time. Record it only after
//     the signature verified, or anyone can use up your nonces.
import { parseSignature, parseSignatureInput, signatureBase } from "../message_signatures/http_signature.ts";

export interface Policy {
	keyid: string;
	required: readonly string[];
	maxAgeSeconds: number;
}

export async function verifyRequest(
	request: Request,
	key: CryptoKey,
	policy: Policy,
	seen: Set<string>,
	now: () => number,
): Promise<boolean> {
	const input = parseSignatureInput(request.headers.get("signature-input"));
	if (!input || input.params.keyid !== policy.keyid) return false;
	if (!policy.required.every((name) => input.components.includes(name))) return false;
	const { created, nonce } = input.params;
	if (typeof created !== "number" || typeof nonce !== "string") return false;
	const age = Math.floor(now() / 1000) - created;
	if (age < 0 || age > policy.maxAgeSeconds) return false;
	const id = `${policy.keyid}:${nonce}`;
	if (seen.has(id)) return false;
	const signature = parseSignature(request.headers.get("signature"), input.label);
	const base = signatureBase(request, input);
	if (!signature || base === undefined) return false;
	const valid = await crypto.subtle.verify("HMAC", key, signature, new TextEncoder().encode(base));
	if (valid) seen.add(id);
	return valid;
}
