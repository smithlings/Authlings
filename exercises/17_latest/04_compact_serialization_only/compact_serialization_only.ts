// I AM NOT DONE

// A JWT is always in the compact serialization: three base64url strings
// joined by dots. JWS also has a JSON serialization, and a library that
// verifies either form while the app reads claims by splitting on "." can
// be handed a JSON token whose signature is real and whose "claims" are
// not (CVE-2022-39227, python-jwt). RFC 8725bis (draft -10) section 3.14:
// "Content with any other characters - especially braces and quotation
// marks - is not a JWT and MUST be rejected."
//
//	/^[0-9a-f]+$/.test(hex); // an allowlist of characters, checked first
//
// TODO:
//  1. Before parsing anything, refuse a token that is not three non-empty
//     runs of base64url characters (letters, digits, "-", "_") joined by
//     two dots.

const COMPACT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

interface Jws {
	protected: string;
	payload: string;
	signature: string;
}

function parse(token: string): Jws | undefined {
	if (token.startsWith("{")) {
		// The flattened JSON serialization (RFC 7515 section 7.2.2).
		try {
			const json: unknown = JSON.parse(token);
			if (typeof json !== "object" || json === null) return undefined;
			const { protected: header, payload, signature } = json as Record<string, unknown>;
			if (typeof header !== "string" || typeof payload !== "string" || typeof signature !== "string") return undefined;
			return { protected: header, payload, signature };
		} catch {
			return undefined;
		}
	}
	const [header, payload, signature, ...rest] = token.split(".");
	if (header === undefined || payload === undefined || signature === undefined || rest.length > 0) return undefined;
	return { protected: header, payload, signature };
}

function json(segment: string): Record<string, unknown> | undefined {
	try {
		const value: unknown = JSON.parse(decoder.decode(Uint8Array.fromBase64(segment, { alphabet: "base64url" })));
		return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : undefined;
	} catch {
		return undefined;
	}
}

/** The claims of an HS256 JWT signed with key, or undefined. */
export async function verifyJwt(token: string, key: CryptoKey): Promise<Record<string, unknown> | undefined> {
	if (!token.startsWith("{") && !COMPACT.test(token)) return undefined;
	const jws = parse(token);
	if (jws === undefined || json(jws.protected)?.alg !== "HS256") return undefined;
	let signature: Uint8Array<ArrayBuffer>;
	try {
		signature = Uint8Array.fromBase64(jws.signature, { alphabet: "base64url" });
	} catch {
		return undefined;
	}
	const valid = await crypto.subtle.verify("HMAC", key, signature, encoder.encode(`${jws.protected}.${jws.payload}`));
	if (!valid) return undefined;
	const claims = token.split(".")[1];
	return claims === undefined ? undefined : json(claims);
}
