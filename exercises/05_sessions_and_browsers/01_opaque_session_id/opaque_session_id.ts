// I AM NOT DONE

// A session cookie holds an opaque random ID that points at state kept on the
// server. If the ID is derived from the user, anyone who knows a username can
// write one cookie and be that user, whatever encoding hides the name.
// RFC 6265bis section 8.4: "servers commonly store a nonce (or "session
// identifier") in a cookie." NIST SP 800-63B-4 section 5.1: session secrets
// come from "an approved random bit generator" and are "at least 64 bits in
// length".
//
//	const id = crypto.randomUUID(); // 122 random bits from the CSPRNG
//	sessions.set(id, username);
//
// TODO:
//  1. Give each login a fresh random session ID that has no relation to the
//     username.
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
			const id = Buffer.from(username).toString("base64url");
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
