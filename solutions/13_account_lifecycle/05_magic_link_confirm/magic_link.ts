// Mail scanners and link previewers open every link in a message before the
// user does. A sign-in link that signs in on GET is spent by the scanner, and
// the user who clicks it later is refused. RFC 9110 section 9.2.1: safe
// methods exist "to allow automated retrieval processes (spiders) and cache
// performance optimization (pre-fetching) to work without fear of causing
// harm". Supabase documents the cause: some email providers "scan incoming
// email for spam or other threats and open the links in it".
//
//	if (request.method === "GET") return new Response(page); // read only
//
// TODO:
//  1. Make GET /magic show a confirmation page and leave the token unused.
//  2. Keep the sign-in in POST /magic.
import { randomBytes, randomUUID } from "node:crypto";

export type Handler = (request: Request) => Promise<Response>;

export interface MagicLinks {
	handler: Handler;
	issue(email: string): string;
}

export function createMagicLinks(): MagicLinks {
	const tokens = new Map<string, string>();

	function signIn(token: string): Response {
		const email = tokens.get(token);
		if (email === undefined) return new Response("expired", { status: 401 });
		tokens.delete(token);
		return new Response(`signed in as ${email}`, {
			headers: { "set-cookie": `session=${randomUUID()}; Path=/; Secure; HttpOnly; SameSite=Lax` },
		});
	}

	function confirmPage(token: string): Response {
		const form = `<form method="post" action="/magic"><input type="hidden" name="token" value="${token}"><button>Sign in</button></form>`;
		return new Response(form, { headers: { "content-type": "text/html" } });
	}

	return {
		issue(email) {
			const token = randomBytes(32).toString("base64url");
			tokens.set(token, email);
			return token;
		},
		handler: async (request) => {
			const url = new URL(request.url);
			if (url.pathname !== "/magic") return new Response("not found", { status: 404 });
			if (request.method === "GET") return confirmPage(url.searchParams.get("token") ?? "");
			if (request.method === "POST") return signIn(new URLSearchParams(await request.text()).get("token") ?? "");
			return new Response("method not allowed", { status: 405 });
		},
	};
}
