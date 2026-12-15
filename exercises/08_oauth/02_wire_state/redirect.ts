// Correct on its own: builds the authorization request URL (RFC 6749 section
// 4.1.1). It sends whatever state it is given and has no opinion about it.
export interface AuthorizationRequest {
	authorizeEndpoint: string;
	clientId: string;
	redirectUri: string;
	state: string;
}

export function authorizationUrl(request: AuthorizationRequest): URL {
	const url = new URL(request.authorizeEndpoint);
	url.searchParams.set("response_type", "code");
	url.searchParams.set("client_id", request.clientId);
	url.searchParams.set("redirect_uri", request.redirectUri);
	url.searchParams.set("state", request.state);
	return url;
}
