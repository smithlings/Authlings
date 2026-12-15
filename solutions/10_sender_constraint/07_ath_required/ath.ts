// `ath` is the hash of the access token, inside the signed proof. It ties
// the proof to one token value. A resource server always has a token, so
// there is no request where the proof may leave `ath` out.
//
// Attack: a proof made with no ath, or for one token, presented with
// another. A client holding tokens for two users can have them swapped
// (RFC 9449 section 7), and a proof made in advance outlives the token it
// was made for (section 11.2). Section 7: "The DPoP proof MUST include the
// ath claim with a valid hash of the associated access token."
//
//	b64u(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))
//
// TODO:
//  1. In checkAth, refuse a proof with no ath claim instead of skipping
//     the comparison.
type Json = Record<string, unknown>;

/** base64url of the SHA-256 of the token's ASCII bytes (RFC 9449 section 4.2). */
export async function accessTokenHash(accessToken: string): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(accessToken));
	return Buffer.from(digest).toString("base64url");
}

/** Throws unless the proof's ath is the hash of the token it came with. */
export async function checkAth(proofClaims: Json, accessToken: string): Promise<void> {
	if (typeof proofClaims.ath !== "string") throw new Error("DPoP proof ath is required at a resource server");
	if (proofClaims.ath !== (await accessTokenHash(accessToken))) throw new Error("DPoP proof ath does not match the access token");
}
