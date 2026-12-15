// The session cookie is the credential, so its attributes decide who can read
// it. HttpOnly hides it from page scripts, so an XSS payload cannot send it
// away. Secure keeps it off plain HTTP. SameSite should be stated, because a
// missing attribute leaves the choice to each browser.
// RFC 6265bis section 4.1.2.6: HttpOnly "instructs the user agent to omit the
// cookie when providing access to cookies via non-HTTP APIs". NIST SP 800-63B-4
// section 5.1.1: cookies "SHALL be tagged to be accessible only on secure
// (i.e., HTTPS) sessions."
//
//	set-cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax
//
// TODO:
//  1. Add Secure, HttpOnly and SameSite=Lax to the session cookie.
export type Handler = (request: Request) => Promise<Response>;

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
	return async (request) => {
		const url = new URL(request.url);
		if (request.method === "POST" && url.pathname === "/login") {
			const form = new URLSearchParams(await request.text());
			const username = form.get("username") ?? "";
			if (passwords.get(username) !== form.get("password")) return new Response("denied", { status: 401 });
			const id = crypto.randomUUID();
			sessions.set(id, username);
			return new Response("welcome", { headers: { "set-cookie": `session=${id}; Path=/; Secure; HttpOnly; SameSite=Lax` } });
		}
		if (url.pathname === "/me") {
			const username = sessions.get(readCookie(request, "session") ?? "");
			return username === undefined ? new Response("anonymous", { status: 401 }) : new Response(username);
		}
		return new Response("not found", { status: 404 });
	};
}
