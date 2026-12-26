// Browsers label every request with Sec-Fetch-Site: same-origin, same-site,
// cross-site, or none for one the user typed. A server can refuse unsafe
// requests by that label, with no token. Refusing only cross-site is a common
// half measure: a sibling subdomain is same-site, and a client that sends no
// label at all gets through.
// Fetch Metadata section 2.3: "Valid Sec-Fetch-Site values include
// "cross-site", "same-origin", "same-site", and "none"." OWASP CSRF Prevention
// Cheat Sheet: "Treat cross-site as untrusted for state-changing actions" and
// treat same-site as allowed "only if your threat model trusts sibling
// subdomains".
//
//	const site = request.headers.get("sec-fetch-site"); // null when absent
//
// TODO:
//  1. Allow an unsafe method (POST, PUT, PATCH, DELETE) only when
//     Sec-Fetch-Site is same-origin or none.
//  2. Keep allowing GET and HEAD, so links from other sites still work.
export type Handler = (request: Request) => Promise<Response>;

export function allowRequest(request: Request): boolean {
	if (request.method === "GET" || request.method === "HEAD") return true;
	const site = request.headers.get("sec-fetch-site");
	return site === "same-origin" || site === "none";
}

const passwords = new Map([
	["alice", "pw-alice"],
	["mallory", "pw-mallory"],
]);

function readCookie(request: Request, name: string): string | undefined {
	for (const part of (request.headers.get("cookie") ?? "").split("; ")) {
		const index = part.indexOf("=");
		if (part.slice(0, index) === name) return part.slice(index + 1);
	}
	return undefined;
}

export function createApp(): Handler {
	const sessions = new Map<string, string>();
	const transfers: string[] = [];
	return async (request) => {
		const url = new URL(request.url);
		if (!allowRequest(request)) return new Response("cross-site request refused", { status: 403 });
		const user = sessions.get(readCookie(request, "__Host-session") ?? "");
		if (request.method === "POST" && url.pathname === "/login") {
			const form = new URLSearchParams(await request.text());
			const username = form.get("username") ?? "";
			if (passwords.get(username) !== form.get("password")) return new Response("denied", { status: 401 });
			const id = crypto.randomUUID();
			sessions.set(id, username);
			return new Response("signed in", { headers: { "set-cookie": `__Host-session=${id}; Path=/; Secure; HttpOnly; SameSite=Lax` } });
		}
		if (user === undefined) return new Response("sign in first", { status: 401 });
		if (request.method === "POST" && url.pathname === "/transfer") {
			const form = new URLSearchParams(await request.text());
			transfers.push(`${user}->${form.get("to")}:${form.get("amount")}`);
			return new Response("sent");
		}
		if (url.pathname === "/transfers") return new Response(transfers.join("\n"));
		return new Response("not found", { status: 404 });
	};
}
