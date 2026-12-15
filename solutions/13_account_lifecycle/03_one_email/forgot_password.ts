// A form can carry the same field twice: email=victim&email=attacker. Code
// that looks the account up with the first value and mails every value sends
// the victim's reset link to the attacker. GitLab CVE-2023-7028 (CVSS 10.0,
// 16.1.0 to 16.7.1): "user account password reset emails could be delivered
// to an unverified email address", through an email parameter that held a
// list of addresses.
//
//	if (params.getAll("redirect_uri").length > 1) return refuse(); // one value or none
//
// TODO:
//  1. Return 400 when the form holds more than one email value, before any
//     lookup or mail.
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
		const emails = new URLSearchParams(await request.text()).getAll("email");
		if (emails.length !== 1) return new Response("bad request", { status: 400 });
		if (config.accounts.has(emails[0] ?? "")) {
			const token = randomBytes(32).toString("base64url");
			for (const to of emails) config.outbox.push({ to, link: `${config.origin}/reset?token=${token}` });
		}
		return new Response("If the address has an account, a mail is on its way.", { status: 202 });
	};
}
