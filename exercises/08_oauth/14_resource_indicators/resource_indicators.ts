// I AM NOT DONE

// An access token that names every API its client may use works at every one
// of them. If the calendar API is hostile or compromised, it can take the
// token it was handed and replay it at the mail API (RFC 9700 section 2.3,
// section 4.10.2). RFC 8707 section 2: "The authorization server SHOULD
// audience-restrict issued access tokens to the resource(s) indicated by the
// "resource" parameter." Section 3: "An audience-restricted access token that
// is legitimately presented to a resource cannot then be taken by that
// resource and presented elsewhere."
//
//	resource=https%3A%2F%2Fapi.example.com%2Fcalendar   // the client says where it will use the token
//
// TODO:
//  1. Put only the requested resources in aud, not every API the client may
//     use. The request is already validated: unknown resources and resources
//     with a fragment answer invalid_target.
export interface Client {
	id: string;
	allowedResources: readonly string[];
}

export interface AccessTokenClaims {
	client_id: string;
	aud: string[];
}

export type IssueResult = AccessTokenClaims | { error: "invalid_target" };

export function issueAccessToken(client: Client, resources: readonly string[]): IssueResult {
	if (resources.length === 0) return { error: "invalid_target" };
	for (const resource of resources) {
		if (resource.includes("#") || !URL.canParse(resource)) return { error: "invalid_target" };
		if (!client.allowedResources.includes(resource)) return { error: "invalid_target" };
	}
	return { client_id: client.id, aud: [...client.allowedResources] };
}
