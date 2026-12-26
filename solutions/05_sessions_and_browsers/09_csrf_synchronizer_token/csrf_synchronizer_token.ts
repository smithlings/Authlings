// CSRF: a page on another origin makes the victim's browser send a request,
// and the browser attaches the session cookie by itself. SameSite does not
// help when the attacker's page is same-site, such as a sibling subdomain. A
// synchronizer token is a random value kept in the server-side session,
// placed in the real form, and compared on every unsafe request. The
// attacker's page cannot read it and cannot guess it.
// OWASP CSRF Prevention Cheat Sheet: "the server-side component must verify the
// existence and validity of the token in that request and compare it to the
// token found in the user session."
//
//	if (form.get("csrf") !== session.csrf) return new Response("refused", { status: 403 });
//
// TODO:
//  1. In POST /transfer, refuse with 403 unless the csrf field equals the
//     token stored in the caller's own session.
export type Handler = (request: Request) => Promise<Response>;

interface Session {
	user: string;
	csrf: string;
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
	const sessions = new Map<string, Session>();
	const transfers: string[] = [];
	return async (request) => {
		const url = new URL(request.url);
		const session = sessions.get(readCookie(request, "__Host-session") ?? "");
		if (request.method === "POST" && url.pathname === "/login") {
			const form = new URLSearchParams(await request.text());
			const username = form.get("username") ?? "";
			if (passwords.get(username) !== form.get("password")) return new Response("denied", { status: 401 });
			const id = crypto.randomUUID();
			sessions.set(id, { user: username, csrf: crypto.randomUUID() });
			return new Response("signed in", { headers: { "set-cookie": `__Host-session=${id}; Path=/; Secure; HttpOnly; SameSite=Lax` } });
		}
		if (session === undefined) return new Response("sign in first", { status: 401 });
		if (request.method === "GET" && url.pathname === "/transfer") {
			return new Response(`<form method="post" action="/transfer"><input type="hidden" name="csrf" value="${session.csrf}"></form>`);
		}
		if (request.method === "POST" && url.pathname === "/transfer") {
			const form = new URLSearchParams(await request.text());
			if (form.get("csrf") !== session.csrf) return new Response("refused", { status: 403 });
			transfers.push(`${session.user}->${form.get("to")}:${form.get("amount")}`);
			return new Response("sent");
		}
		if (url.pathname === "/transfers") return new Response(transfers.join("\n"));
		return new Response("not found", { status: 404 });
	};
}
