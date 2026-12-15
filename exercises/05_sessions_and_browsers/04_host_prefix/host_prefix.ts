// I AM NOT DONE

// The __Host- prefix makes the browser enforce what a server cannot check: a
// cookie with this name is stored only if it is Secure, has Path=/ and has no
// Domain, so it is bound to one host. A sibling cannot toss one in, and the
// cookie is never sent to the siblings, as the last exercise's attack did.
// RFC 6265bis section 4.1.3.2: "If a cookie's name begins with a case-sensitive
// match for the string __Host-, then the cookie will have been set with a
// Secure attribute, a Path attribute with a value of /, and no Domain
// attribute." NIST SP 800-63B-4 section 5.1.1: "SHOULD have the "__Host-"
// prefix and set "Path=/"."
//
//	set-cookie: __Host-sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax
//
// TODO:
//  1. Name the session cookie __Host-session and remove its Domain attribute.
export type Handler = (request: Request) => Promise<Response>;

const sessionCookie = { name: "session", attributes: "Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Lax" };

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
			return new Response("welcome", { headers: { "set-cookie": `${sessionCookie.name}=${id}; ${sessionCookie.attributes}` } });
		}
		if (url.pathname === "/me") {
			const username = sessions.get(firstCookie(request, sessionCookie.name) ?? "");
			return username === undefined ? new Response("anonymous", { status: 401 }) : new Response(username);
		}
		return new Response("not found", { status: 404 });
	};
}
