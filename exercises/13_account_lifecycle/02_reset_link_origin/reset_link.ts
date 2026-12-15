// I AM NOT DONE

// The Host header and the request URL come from the client. If the reset
// link is built from them, an attacker posts the victim's address to their
// own host and the victim receives a mail that links to the attacker, who
// reads the token from the request log (Host header poisoning).
// OWASP Forgot Password Cheat Sheet: "Don't rely on the Host header while
// creating the reset URLs to avoid Host Header Injection attacks."
//
//	const loginUrl = `${config.origin}/login`; // the origin comes from deployment settings
//
// TODO:
//  1. Build the reset link from config.origin.
import { randomBytes } from "node:crypto";

export type Handler = (request: Request) => Promise<Response>;

export interface Mail {
	to: string;
	link: string;
}

export interface Config {
	origin: string;
	outbox: Mail[];
	accounts: ReadonlySet<string>;
}

export function createForgotHandler(config: Config): Handler {
	return async (request) => {
		const url = new URL(request.url);
		if (request.method !== "POST" || url.pathname !== "/forgot") return new Response("not found", { status: 404 });
		const email = new URLSearchParams(await request.text()).get("email") ?? "";
		if (config.accounts.has(email)) {
			const token = randomBytes(32).toString("base64url");
			config.outbox.push({ to: email, link: `${url.origin}/reset?token=${token}` });
		}
		return new Response("If the address has an account, a mail is on its way.", { status: 202 });
	};
}
