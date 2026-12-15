// I AM NOT DONE

// Every refused token gets the same response. A server that says "unknown
// key", "bad secret" or "expired" tells an attacker which guesses were close:
// a key id that exists, a secret worth more guesses (CWE-204, observable
// response discrepancy). A server that echoes the token puts attacker input
// into headers and logs (CWE-209, CWE-532). The reason goes to the server's
// own log, and the client gets one answer.
//
// RFC 6750 section 3: error_description is "a human-readable explanation
// that is not meant to be displayed to end-users", so it carries no detail
// an attacker could use.
//
//	new Response(null, { status: 429, headers: { "Retry-After": "30" } });
//
// TODO:
//  1. Make refusal() take no arguments and send the same status, header and
//     body for every reason. Keep calling log(reason) at the call site.

import crypto from "node:crypto";
import { parseBearer } from "./parse_bearer.ts";

export interface ApiKey {
	readonly user: string;
	readonly secretSha256: Buffer;
	readonly expiresAt: number;
	readonly revoked: boolean;
}

type Reason = "unknown-key" | "bad-secret" | "expired" | "revoked";

function refusal(reason: Reason, token: string): Response {
	const description = `${reason}: ${token}`;
	return Response.json(
		{ error: reason },
		{ status: 401, headers: { "WWW-Authenticate": `Bearer realm="vault", error="invalid_token", error_description="${description}"` } },
	);
}

function check(token: string, keys: ReadonlyMap<string, ApiKey>, now: number): Reason | ApiKey {
	const [keyId = "", secret = ""] = token.split(".");
	const key = keys.get(keyId);
	if (key === undefined) return "unknown-key";
	const presented = crypto.createHash("sha256").update(secret).digest();
	if (!crypto.timingSafeEqual(presented, key.secretSha256)) return "bad-secret";
	if (key.revoked) return "revoked";
	if (now >= key.expiresAt) return "expired";
	return key;
}

export function createVaultApi(
	keys: ReadonlyMap<string, ApiKey>,
	now: () => number,
	log: (line: string) => void,
): (request: Request) => Promise<Response> {
	return async (request) => {
		const value = request.headers.get("Authorization");
		if (value === null) {
			return new Response(null, { status: 401, headers: { "WWW-Authenticate": 'Bearer realm="vault"' } });
		}
		const token = parseBearer(value);
		if (token === undefined) {
			return new Response(null, { status: 400, headers: { "WWW-Authenticate": 'Bearer realm="vault", error="invalid_request"' } });
		}
		const result = check(token, keys, now());
		if (typeof result === "string") {
			log(`refused api key: ${result}`);
			return refusal(result, token);
		}
		return Response.json({ secrets: ["db-password-rotation"], user: result.user });
	};
}
