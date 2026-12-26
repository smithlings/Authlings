// Logout ends the session on the server. Clearing the cookie only tidies the
// browser: anyone who copied the ID earlier (a log line, a proxy, malware)
// can keep using it until the server forgets it.
// NIST SP 800-63B-4 section 5.1: "Secrets are erased or invalidated by the
// session subject when the subscriber logs out." OWASP Session Management
// Cheat Sheet: "the web application must invalidate the session at least on
// server side."
//
//	sessions.delete(id); // the server forgets the session
//
// TODO:
//  1. In /logout, delete the session from the server as well as clearing the
//     cookie.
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

const attributes = "Path=/; Secure; HttpOnly; SameSite=Lax";

export function createApp(): Handler {
	const sessions = new Map<string, string>();
	return async (request) => {
		const url = new URL(request.url);
		const incoming = readCookie(request, "session") ?? "";
		if (request.method === "POST" && url.pathname === "/login") {
			const form = new URLSearchParams(await request.text());
			const username = form.get("username") ?? "";
			if (passwords.get(username) !== form.get("password")) return new Response("denied", { status: 401 });
			const id = crypto.randomUUID();
			sessions.set(id, username);
			return new Response("signed in", { headers: { "set-cookie": `session=${id}; ${attributes}` } });
		}
		if (request.method === "POST" && url.pathname === "/logout") {
			sessions.delete(incoming);
			return new Response("signed out", { headers: { "set-cookie": `session=; ${attributes}; Max-Age=0` } });
		}
		if (url.pathname === "/me") {
			const user = sessions.get(incoming);
			return user === undefined ? new Response("anonymous", { status: 401 }) : new Response(user);
		}
		return new Response("not found", { status: 404 });
	};
}
