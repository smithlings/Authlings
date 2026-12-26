// I AM NOT DONE

// SameSite=None tells the browser to attach the cookie to requests from every
// site. Teams set it to make an embedded widget or a partner call work, and
// from then on any page on the web can submit a form to the app as the user.
// Lax keeps the cookie on cross-site top-level GET navigations, so links still
// land logged in, and withholds it from cross-site POSTs and subresources.
// RFC 6265bis section 4.1.2.7: "If the value is "None", the cookie will be sent
// with same-site and cross-site requests." Section 8.2: "the issue stems from
// cookies being a form of ambient authority."
//
//	set-cookie: __Host-session=abc; Path=/; Secure; HttpOnly; SameSite=Lax
//
// TODO:
//  1. Set the session cookie to SameSite=Lax. The partner integration moves
//     to a bearer token on its own API, which is outside this exercise.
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
	const transfers: string[] = [];
	return async (request) => {
		const url = new URL(request.url);
		const user = sessions.get(readCookie(request, "__Host-session") ?? "");
		if (request.method === "POST" && url.pathname === "/login") {
			const form = new URLSearchParams(await request.text());
			const username = form.get("username") ?? "";
			if (passwords.get(username) !== form.get("password")) return new Response("denied", { status: 401 });
			const id = crypto.randomUUID();
			sessions.set(id, username);
			return new Response("signed in", { headers: { "set-cookie": `__Host-session=${id}; Path=/; Secure; HttpOnly; SameSite=None` } });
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
