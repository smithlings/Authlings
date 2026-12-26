// A token kept in localStorage can be read by any script that runs on the page:
// one cross-site scripting hole, or one compromised dependency, and every
// user's token leaves in a request to the attacker. A session cookie marked
// HttpOnly is out of reach of scripts, so the browser attaches it and the
// script never sees it. Here the login answer hands the token to the
// front-end, which stores it.
// OWASP Session Management Cheat Sheet: "These APIs are accessible to any
// JavaScript executing in the origin, so a single XSS vulnerability discloses
// every token." NIST SP 800-63B-4 section 5.1.1: cookies "SHOULD be tagged as
// inaccessible via JavaScript (i.e., HttpOnly)."
//
//	new Response(null, { status: 204, headers: { "x-example": "1" } })
//
// TODO:
//  1. Answer a login with 204, no body, and the session ID in a
//     __Host-session cookie that is Secure, HttpOnly and SameSite=Lax.
export type Handler = (request: Request) => Promise<Response>;

const passwords = new Map([
	["alice", "pw-alice"],
	["mallory", "pw-mallory"],
]);

export function loginResponse(id: string): Response {
	return new Response(null, {
		status: 204,
		headers: { "set-cookie": `__Host-session=${id}; Path=/; Secure; HttpOnly; SameSite=Lax` },
	});
}

function credential(request: Request): string {
	const bearer = /^Bearer (\S+)$/.exec(request.headers.get("authorization") ?? "")?.[1];
	return bearer ?? /(?:^|; )__Host-session=([^;]*)/.exec(request.headers.get("cookie") ?? "")?.[1] ?? "";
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
			return loginResponse(id);
		}
		const user = sessions.get(credential(request));
		if (url.pathname === "/me") {
			return user === undefined ? new Response("anonymous", { status: 401 }) : new Response(user);
		}
		return new Response("not found", { status: 404 });
	};
}
