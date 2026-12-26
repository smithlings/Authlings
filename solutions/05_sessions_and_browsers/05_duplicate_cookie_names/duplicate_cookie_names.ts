// A Cookie header can carry two cookies with one name, set by different
// siblings or with different Path or Domain. The server cannot tell which one
// it issued, and browsers order them in ways it should not depend on. When the
// name that identifies a session appears twice, refuse the request.
// RFC 6265bis section 4.2.2: "if the Cookie header field contains two cookies
// with the same name (e.g., that were set with different Path or Domain
// attributes), servers SHOULD NOT rely upon the order in which these cookies
// appear in the header field."
//
//	cookie: session=aaa; session=bbb   // two values, no way to know which is ours
//
// TODO:
//  1. Make readCookie return undefined when the name appears more than once.
export type Handler = (request: Request) => Promise<Response>;

const passwords = new Map([
	["alice", "pw-alice"],
	["mallory", "pw-mallory"],
]);

function readCookie(request: Request, name: string): string | undefined {
	const values: string[] = [];
	for (const part of (request.headers.get("cookie") ?? "").split("; ")) {
		const index = part.indexOf("=");
		if (part.slice(0, index) === name) values.push(part.slice(index + 1));
	}
	return values.length === 1 ? values[0] : undefined;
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
