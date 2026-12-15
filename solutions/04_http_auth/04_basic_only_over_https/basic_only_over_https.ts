// A Basic challenge on plain HTTP asks the browser to send the password in
// the clear, where anyone on the path reads it (03). So a server never
// challenges for Basic, and never reads Basic credentials, over http:. It
// redirects to https first, and the password only ever crosses TLS.
//
// RFC 9110 section 17.16.1: "Services that depend on individual user
// authentication require a secured connection prior to exchanging
// credentials". RFC 7617 section 4: Basic "SHOULD NOT be used (without
// enhancements such as HTTPS [RFC2818]) to protect sensitive or valuable
// information."
//
//	const url = new URL(request.url);
//	url.pathname = "/login"; // a URL is editable in place
//
// TODO:
//  1. Before reading any credentials, answer a request whose URL is not
//     https: with 308 and a Location on https:, and no challenge.

import { parseBasic } from "./parse_basic.ts";

export type PasswordCheck = (userId: string, password: string) => Promise<boolean>;

export function createInvoiceApi(checkPassword: PasswordCheck): (request: Request) => Promise<Response> {
	return async (request) => {
		const url = new URL(request.url);
		if (url.protocol !== "https:") {
			url.protocol = "https:";
			return new Response(null, { status: 308, headers: { Location: url.href } });
		}
		const credentials = parseBasic(request.headers.get("Authorization") ?? "");
		if (credentials === undefined || !(await checkPassword(credentials.userId, credentials.password))) {
			return new Response(null, {
				status: 401,
				headers: { "WWW-Authenticate": 'Basic realm="invoices", charset="UTF-8"' },
			});
		}
		return Response.json({ invoices: ["INV-2026-0042"], user: credentials.userId });
	};
}
