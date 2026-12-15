// I AM NOT DONE

// `htu` says which URI the proof was made for. The server compares it with
// the URI it serves, and that URI has to come from configuration. `Host`,
// `X-Forwarded-Host` and `Forwarded` are request headers, and Node frameworks
// build `request.url` from `Host`: all of them are written by the sender.
//
// Attack: another API the client also calls (photos.example.org) receives
// its token and proof, then replays both here with X-Forwarded-Host or Host
// set to its own name, so the proof's htu matches the rebuilt URI. RFC 9449
// section 4.3, check 9: "The htu claim matches the HTTP URI value for the
// HTTP request in which the JWT was received, ignoring any query and
// fragment parts."
//
//	new URL("https://photos.example.org/accounts/42?page=2").pathname  // "/accounts/42"
//
// TODO:
//  1. Make expectedHtu use the configured origin plus the request's path,
//     and read no header and no host from the request.
type Json = Record<string, unknown>;

/** The URI a proof for this request must name. origin is configured, as "https://api.example.com". */
export function expectedHtu(request: Request, origin: string): string {
	const { host, pathname } = new URL(request.url);
	const { protocol } = new URL(origin);
	return `${protocol}//${request.headers.get("x-forwarded-host") ?? host}${pathname}`;
}

export function checkHtu(proofClaims: Json, request: Request, origin: string): void {
	if (proofClaims.htu !== expectedHtu(request, origin)) throw new Error("DPoP proof htu does not match this request");
}
