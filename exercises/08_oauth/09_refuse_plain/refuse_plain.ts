// I AM NOT DONE

// The "plain" PKCE method sends the verifier itself as the challenge, so an
// attacker who can read the authorization request (a proxy log, a shared
// device) holds everything needed to redeem the code. A missing
// code_challenge_method means plain too. RFC 9700 section 2.1.1: clients
// "SHOULD use PKCE code challenge methods that do not expose the PKCE
// verifier in the authorization request ... Currently, S256 is the only such
// method." OAuth 2.1 (draft-ietf-oauth-v2-1-18) removes plain. RFC 7636
// section 4.3 sets the default:
//
//	code_challenge_method  OPTIONAL, defaults to "plain" if not present
//
// TODO:
//  1. Accept only code_challenge_method=S256. Refuse plain, a missing method
//     and anything else with invalid_request.
export type PkceCheck = { ok: true; challenge: string } | { ok: false; error: "invalid_request"; description: string };

export function checkPkceParameters(params: URLSearchParams): PkceCheck {
	const challenge = params.get("code_challenge");
	if (challenge === null) return { ok: false, error: "invalid_request", description: "code_challenge is required" };
	const method = params.get("code_challenge_method") ?? "plain";
	if (method !== "S256" && method !== "plain") return { ok: false, error: "invalid_request", description: "unknown code_challenge_method" };
	// An S256 challenge is a base64url SHA-256 digest: 43 characters.
	if (method === "S256" && !/^[A-Za-z0-9_-]{43}$/.test(challenge))
		return { ok: false, error: "invalid_request", description: "malformed code_challenge" };
	return { ok: true, challenge };
}
