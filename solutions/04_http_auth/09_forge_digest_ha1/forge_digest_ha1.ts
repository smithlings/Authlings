// A Digest server stores H(A1), the hash of "username:realm:password", and
// checks every login against it. The client's answer is built from H(A1) and
// the server's nonce, never from the password itself, so whoever steals the
// password file can answer any challenge without cracking one hash. Here you
// are that thief, holding only H(A1) for Mufasa.
//
// RFC 7616 section 5.2: "the password file must be protected as if it
// contained unencrypted passwords, because, for the purpose of accessing
// documents in its realm, it effectively does."
//
// Section 3.4.1, for qop=auth and H = SHA-256, hex encoded:
//	response = H( H(A1) ":" nonce ":" nc ":" cnonce ":" qop ":" H(A2) )
//	A2       = method ":" request-uri
//
//	sha256Hex("GET:/dir/index.html");
//
// TODO:
//  1. Fill forgeResponse so it returns the response value for the challenge,
//     using the stolen H(A1) and no password.

import crypto from "node:crypto";

export interface DigestAnswer {
	readonly realm: string;
	readonly nonce: string;
	readonly nc: string;
	readonly cnonce: string;
	readonly qop: string;
	readonly method: string;
	readonly uri: string;
}

function sha256Hex(data: string): string {
	return crypto.createHash("sha256").update(data).digest("hex");
}

export function forgeResponse(ha1: string, answer: DigestAnswer): string {
	const ha2 = sha256Hex(`${answer.method}:${answer.uri}`);
	return sha256Hex(`${ha1}:${answer.nonce}:${answer.nc}:${answer.cnonce}:${answer.qop}:${ha2}`);
}

// The server being attacked. It keeps H(A1) per user, as RFC 7616 section 5.2
// describes, and has never stored a password. It checks a response with its
// own copy of the formula, so a wrong forgeResponse is refused.
function params(header: string | null): Map<string, string> {
	const found = new Map<string, string>();
	for (const match of (header ?? "").matchAll(/(\w+)=(?:"([^"]*)"|([^,\s]+))/g)) {
		found.set(match[1] ?? "", match[2] ?? match[3] ?? "");
	}
	return found;
}

export function createDigestServer(
	passwordFile: ReadonlyMap<string, string>,
	nextNonce: () => string,
	realm: string,
): (request: Request) => Promise<Response> {
	const issued = new Set<string>();
	return async (request) => {
		const sent = params(request.headers.get("Authorization"));
		const ha1 = passwordFile.get(sent.get("username") ?? "");
		const nonce = sent.get("nonce") ?? "";
		if (ha1 !== undefined && issued.delete(nonce)) {
			const url = new URL(request.url);
			const ha2 = sha256Hex(`${request.method}:${url.pathname}${url.search}`);
			const kd = `${ha1}:${nonce}:${sent.get("nc")}:${sent.get("cnonce")}:${sent.get("qop")}:${ha2}`;
			if (sent.get("response") === sha256Hex(kd)) return Response.json({ document: "index.html" });
		}
		const fresh = nextNonce();
		issued.add(fresh);
		return new Response(null, {
			status: 401,
			headers: { "WWW-Authenticate": `Digest realm="${realm}", qop="auth", algorithm=SHA-256, nonce="${fresh}"` },
		});
	};
}
