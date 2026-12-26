// Helpers for the Txn-Token exercises (draft-ietf-oauth-transaction-tokens-11):
// a signer, and a claim set shaped like section 9.2.

const encoder = new TextEncoder();

export const trustDomain = "prod.example.com";

export function base64url(data: string | Uint8Array): string {
	return (typeof data === "string" ? encoder.encode(data) : data).toBase64({ alphabet: "base64url", omitPadding: true });
}

/** A compact JWS signed with ES256, header and claims as given. */
export async function signJwt(header: Record<string, unknown>, claims: Record<string, unknown>, key: CryptoKey): Promise<string> {
	const input = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(claims))}`;
	const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, encoder.encode(input));
	return `${input}.${base64url(new Uint8Array(signature))}`;
}

/** The JWT header of a Txn-Token (section 9.1). */
export const txnHeader = { typ: "txntoken+jwt", alg: "ES256", kid: "tts-2026-12" };

/** The claims of a Txn-Token issued at nowMs and valid for five minutes, with overrides applied (section 9.2). */
export function txnClaims(nowMs: number, overrides: Record<string, unknown> = {}): Record<string, unknown> {
	const iat = Math.floor(nowMs / 1000);
	return {
		iat,
		exp: iat + 300,
		aud: trustDomain,
		txn: crypto.randomUUID(),
		sub: "user:6f1d2c1e",
		scope: "orders.read orders.create",
		tctx: { action: "BUY", ticker: "MSFT", quantity: "100" },
		req_wl: "gateway.prod.example.com",
		...overrides,
	};
}
