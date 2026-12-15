// An identity provider that revokes a session sends the apps a Security
// Event Token. receiveSet verifies it (typ secevent+jwt, no sub, no exp, the
// right issuer and audience) and records the session id in app.revoked. The
// session lookup in handleRequest never reads that set, so a revoked session
// keeps working until it expires. CAEP 1.0 section 3.1: "Session Revoked
// signals that the session identified by the subject has been revoked." SSF
// 1.0 section 4.1 sets the SET profile, RFC 8417 section 2.2 the events claim.
//
//	new Set(["sid-1"]).has("sid-2"); // false
//
// TODO:
//  1. Refuse, with 401, a request whose session id is in app.revoked.
import { type Json, verifyJws } from "../jws/jws.ts";

const sessionRevoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";

export interface App {
	/** The IdP whose events are accepted, and the receiver identifier it addresses them to. */
	issuer: string;
	audience: string;
	transmitterKey: CryptoKey;
	/** Session id to user id. */
	sessions: Map<string, string>;
	revoked: Set<string>;
}

// The Security Event Token receiver (RFC 8935 push delivery): records the sessions it names.
async function receiveSet(request: Request, app: App): Promise<Response> {
	const invalid = (): Response =>
		new Response(JSON.stringify({ err: "invalid_request" }), { status: 400, headers: { "content-type": "application/json" } });
	const jws = await verifyJws(await request.text(), app.transmitterKey);
	if (jws?.header.typ !== "secevent+jwt") return invalid();
	const { iss, aud, sub_id: subject, events } = jws.payload as Json & { sub_id?: Json; events?: Json };
	if (iss !== app.issuer || aud !== app.audience || "sub" in jws.payload || "exp" in jws.payload) return invalid();
	if (!events?.[sessionRevoked] || subject?.format !== "opaque" || typeof subject.id !== "string") return invalid();
	app.revoked.add(subject.id);
	return new Response(null, { status: 202 });
}

// The API: a session cookie names a session, which names a user.
export async function handleRequest(request: Request, app: App): Promise<Response> {
	const sessionId = /(?:^|; )sid=([^;]+)/.exec(request.headers.get("cookie") ?? "")?.[1];
	if (sessionId !== undefined && app.revoked.has(sessionId)) return new Response("unauthorized", { status: 401 });
	const userId = sessionId === undefined ? undefined : app.sessions.get(sessionId);
	if (userId === undefined) return new Response("unauthorized", { status: 401 });
	return new Response(JSON.stringify({ user: userId }), { status: 200, headers: { "content-type": "application/json" } });
}

export function createApp(app: App): (request: Request) => Promise<Response> {
	return async (request) => {
		const { pathname } = new URL(request.url);
		if (request.method === "POST" && pathname === "/ssf/events") return receiveSet(request, app);
		return handleRequest(request, app);
	};
}
