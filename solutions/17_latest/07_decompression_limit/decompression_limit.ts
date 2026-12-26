// A JWE with "zip": "DEF" carries DEFLATE-compressed plaintext, and DEFLATE
// shrinks a run of zeros a thousandfold. A few kilobytes of token can
// inflate to gigabytes in the recipient's memory: the "JWT bomb"
// (CVE-2024-33664, python-jose). RFC 8725bis (draft -10) section 3.15:
// "Implementations are RECOMMENDED to set a reasonable upper limit on the
// decompressed size of a JWE", with "250 KB in one implementation" as the
// example. Stop inflating at the limit, rather than measuring afterwards.
//
//	inflateRawSync(data, { finishFlush: constants.Z_SYNC_FLUSH });
//
// TODO:
//  1. Pass maxOutputLength: MAX_PLAINTEXT_BYTES to inflateRawSync, so zlib
//     stops at the limit and throws a RangeError.

import { inflateRawSync } from "node:zlib";

export const MAX_PLAINTEXT_BYTES = 250_000;

/** The JWE plaintext after the "zip" step (RFC 7516 section 5.2, step 18). */
export function decompress(header: Record<string, unknown>, plaintext: Uint8Array): Uint8Array {
	if (header.zip === undefined) return plaintext;
	if (header.zip !== "DEF") throw new TypeError(`unsupported zip ${String(header.zip)}`);
	return inflateRawSync(plaintext, { maxOutputLength: MAX_PLAINTEXT_BYTES });
}
