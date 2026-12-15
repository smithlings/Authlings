// Correct on its own: trades an authorization code for the signed-in user's
// subject (RFC 6749 section 4.1.3). It redeems whatever code it is given and
// does not know which browser the code was meant for.
export interface CodeExchange {
	tokenEndpoint: string;
	clientId: string;
	redirectUri: string;
	code: string;
}

/** The subject the authorization server issued the code for, or undefined when it refuses. */
export async function exchangeCode(fetchFn: typeof fetch, exchange: CodeExchange): Promise<string | undefined> {
	const response = await fetchFn(exchange.tokenEndpoint, {
		method: "POST",
		body: new URLSearchParams({
			grant_type: "authorization_code",
			code: exchange.code,
			client_id: exchange.clientId,
			redirect_uri: exchange.redirectUri,
		}),
	});
	if (!response.ok) return undefined;
	const body: unknown = await response.json();
	if (typeof body !== "object" || body === null || !("sub" in body) || typeof body.sub !== "string") return undefined;
	return body.sub;
}
