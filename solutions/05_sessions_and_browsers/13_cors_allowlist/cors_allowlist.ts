// Answer CORS with an allowlist of exact origins, and send Vary: Origin. The
// preflight below already checks the list. The response to the real request
// does not: it still echoes whichever Origin arrives, and a simple credentialed
// GET never needs a preflight.
// Fetch section 3.3.3 describes Access-Control-Allow-Origin as "returning the
// literal value of the `Origin` request header (which can be `null`) or `*`".
// The server decides which origins may read its responses.
//
//	const allowed = origin !== null && partners.has(origin);
//
// TODO:
//  1. Send Access-Control-Allow-Origin and Access-Control-Allow-Credentials on
//     the response to the real request only when the Origin is a partner.
import type { Handler } from "#kit/browser.ts";

const partners = new Set(["https://partner.example.org"]);

function varyOrigin(): Headers {
	return new Headers({ vary: "origin" });
}

function allowCredentials(origin: string): Headers {
	const headers = varyOrigin();
	headers.set("access-control-allow-origin", origin);
	headers.set("access-control-allow-credentials", "true");
	return headers;
}

export function createApi(): Handler {
	const sessions = new Map<string, string>();
	return async (request) => {
		const url = new URL(request.url);
		const origin = request.headers.get("origin");
		if (request.method === "OPTIONS") {
			const headers = origin !== null && partners.has(origin) ? allowCredentials(origin) : varyOrigin();
			return new Response(null, { status: 204, headers });
		}
		const cors = origin !== null && partners.has(origin) ? allowCredentials(origin) : varyOrigin();
		if (request.method === "POST" && url.pathname === "/login") {
			const form = new URLSearchParams(await request.text());
			const id = crypto.randomUUID();
			sessions.set(id, form.get("username") ?? "");
			cors.set("set-cookie", `session=${id}; Path=/; Secure; HttpOnly; SameSite=None`);
			return new Response("signed in", { headers: cors });
		}
		const cookie = /(?:^|; )session=([^;]*)/.exec(request.headers.get("cookie") ?? "")?.[1] ?? "";
		const user = sessions.get(cookie);
		if (user === undefined) return new Response("anonymous", { status: 401, headers: cors });
		return Response.json({ user, email: `${user}@example.org` }, { headers: cors });
	};
}
