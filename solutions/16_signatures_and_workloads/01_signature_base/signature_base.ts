// The signature covers one string, the signature base, and the verifier has
// to rebuild it byte for byte. The last line is always "@signature-params",
// which puts the covered list, created, keyid and nonce under the signature
// too. Without it an attacker can change them and the signature still checks.
// RFC 9421 section 2.3: the signature parameters component "is REQUIRED as
// the last line of the signature base".
//
//	signature-base = *( signature-base-line LF ) signature-params-line
//
// input.paramsText is the Signature-Input member after the label: the inner
// list and its parameters, as sent.
//
// TODO:
//  1. End the signature base with the line "@signature-params": followed by
//     input.paramsText. The lines are joined with LF and none follows the last.
import { componentValue, type SignatureInput } from "../message_signatures/http_signature.ts";

export function signatureBase(request: Request, input: SignatureInput): string | undefined {
	const lines: string[] = [];
	for (const name of input.components) {
		const value = componentValue(request, name);
		if (value === undefined) return undefined;
		lines.push(`"${name}": ${value}`);
	}
	lines.push(`"@signature-params": ${input.paramsText}`);
	return lines.join("\n");
}
