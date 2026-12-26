// I AM NOT DONE

// An allowlist entry is a whole origin, compared as a whole string. Matching
// by prefix or suffix lets an attacker register a host that contains yours.
// Allowing the origin "null" lets any sandboxed iframe, data: URL or
// cross-origin redirect read the API, because all of them send Origin: null.
// Fetch section 3.3.3: Access-Control-Allow-Origin is "the literal value of
// the `Origin` request header (which can be `null`) or `*`", and section
// 3.3.5 shows that "A serialized origin has no trailing slash."
//
//	["red", "green"].includes("redwood"); // false: whole-value membership
//
// TODO:
//  1. Make isPartnerOrigin true only for an origin equal to a listed one.
import type { Handler } from "#kit/browser.ts";

const partners = ["https://partner.example.org"];

export function isPartnerOrigin(origin: string): boolean {
	return origin === "null" || partners.some((partner) => origin.startsWith(partner));
}

export function createApi(): Handler {
	const sessions = new Map<string, string>();
	return async (request) => {
		const url = new URL(request.url);
		const origin = request.headers.get("origin");
		const cors = new Headers({ vary: "origin" });
		if (origin !== null && isPartnerOrigin(origin)) {
			cors.set("access-control-allow-origin", origin);
			cors.set("access-control-allow-credentials", "true");
		}
		if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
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
