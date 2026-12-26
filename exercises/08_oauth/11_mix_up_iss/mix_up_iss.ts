// I AM NOT DONE

// A client that works with several authorization servers must know which one
// answered. In the mix-up attack the user picks the attacker's server, the
// attacker redirects them on to the legitimate one, and the legitimate server's code
// comes back to a client that still believes it is talking to the attacker,
// so it sends the code to the attacker's token endpoint (RFC 9700 section
// 4.4.1). RFC 9207 section 2.4: clients "compare the result to the issuer
// identifier of the authorization server where the authorization request was
// sent to". "One of our issuers" is not that check.
//
//	flow.issuer  // stored in the session when the authorization request was sent
//
// TODO:
//  1. Refuse a response whose iss is not flow.issuer, even when it names
//     another server this client knows.
export interface AuthorizationServer {
	issuer: string;
	tokenEndpoint: string;
	/** authorization_response_iss_parameter_supported from its metadata (RFC 9207 section 3). */
	issParameterSupported: boolean;
}

/** What the client stored in the browser's session when it sent the user away. */
export interface PendingFlow {
	issuer: string;
	state: string;
}

export type CallbackResult = { ok: true; server: AuthorizationServer; code: string } | { ok: false; reason: string };

export function readAuthorizationResponse(
	servers: readonly AuthorizationServer[],
	flow: PendingFlow,
	params: URLSearchParams,
): CallbackResult {
	const server = servers.find((candidate) => candidate.issuer === flow.issuer);
	const code = params.get("code");
	if (server === undefined || code === null) return { ok: false, reason: "unknown flow" };
	if (params.get("state") !== flow.state) return { ok: false, reason: "state does not match" };
	const iss = params.get("iss");
	if (iss === null) {
		if (server.issParameterSupported) return { ok: false, reason: "iss missing" };
	} else if (!servers.some((known) => known.issuer === iss)) {
		return { ok: false, reason: "iss names another server" };
	}
	return { ok: true, server, code };
}
