// Forge: cookie tossing. blog.example.com is a sibling of app.example.com. A
// cookie has no integrity across siblings, so the blog can set a cookie for
// the whole registrable domain, and a longer Path sorts first in the Cookie
// header, ahead of the victim's own. The app below reads the first cookie
// named session, so the victim ends up inside the attacker's account.
// RFC 6265bis section 8.6: "The foo.site.example server can set a cookie with a
// Domain attribute of "site.example"", and section 5.8.3: "Cookies with longer
// paths are listed before cookies with shorter paths."
//
//	set-cookie: name=value; Domain=site.example; Path=/deeper
//
// TODO:
//  1. Return the Set-Cookie value that the blog sends so that the app reads
//     the attacker's session ID, even when the victim is already logged in.
export function tossingCookie(attackerSessionId: string): string {
	return `session=${attackerSessionId}; Domain=example.com; Path=/me`;
}

// The vulnerable app: the first cookie named session wins.
export type Handler = (request: Request) => Promise<Response>;

const passwords = new Map([
	["alice", "pw-alice"],
	["mallory", "pw-mallory"],
]);

function firstCookie(request: Request, name: string): string | undefined {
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
			const username = sessions.get(firstCookie(request, "session") ?? "");
			return username === undefined ? new Response("anonymous", { status: 401 }) : new Response(username);
		}
		return new Response("not found", { status: 404 });
	};
}
