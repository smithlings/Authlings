// I AM NOT DONE

// A refresh token mints a new access token every few minutes, so the token's
// iat is always fresh while the user's last sign-in may be a week old. A
// transfer endpoint that measures recency from iat never asks for MFA again.
// RFC 9470 section 6.1: auth_time and acr "are established at user-authentication
// time and will not change in the event of access token renewals." Section 3: the
// resource server answers 401 with error="insufficient_user_authentication" and max_age or acr_values.
//
//	WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age="300"
//
// TODO:
//  1. Compute the age of the authentication from the introspected auth_time, so a renewed token
//     from an old sign-in is challenged with max_age.

/** The RFC 9470 section 6.2 members of an RFC 7662 introspection response that this endpoint reads. */
export interface Introspection {
	active: boolean;
	/** Seconds since the epoch. */
	iat: number;
	auth_time: number;
	acr: string;
}

export type Introspect = (token: string) => Promise<Introspection | undefined>;

export const REQUIRED_ACR = "urn:example:acr:mfa";
export const MAX_AGE_SECONDS = 300;

function challenge(...params: string[]): Response {
	return new Response(null, { status: 401, headers: { "WWW-Authenticate": ["Bearer", params.join(", ")].filter(Boolean).join(" ") } });
}

export function createTransfersEndpoint(introspect: Introspect, now: () => number): (request: Request) => Promise<Response> {
	return async (request) => {
		const token = /^Bearer (\S+)$/.exec(request.headers.get("authorization") ?? "")?.[1];
		if (!token) return challenge();
		const info = await introspect(token);
		if (!info?.active) return challenge('error="invalid_token"');
		const problems: string[] = [];
		if (info.acr !== REQUIRED_ACR) problems.push(`acr_values="${REQUIRED_ACR}"`);
		if (now() / 1000 - info.iat > MAX_AGE_SECONDS) problems.push(`max_age="${MAX_AGE_SECONDS}"`);
		if (problems.length > 0) {
			return challenge(
				'error="insufficient_user_authentication"',
				'error_description="A recent multi-factor sign-in is required"',
				...problems,
			);
		}
		return new Response("transfer accepted", { status: 200 });
	};
}
