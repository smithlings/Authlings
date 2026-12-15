// A token exchange service (an STS) hands a service a new token to call the
// next service downstream on a user's behalf. If it copies the scope the
// caller asks for, a service holding a read-only token can ask for write and
// get it: the exchange became a privilege escalation. RFC 8693 section 5
// suggests scope because it "restricts the contexts in which the delegated
// rights can be exercised". RFC 8693 leaves the policy to the server. Ours
// matches RFC 6749 section 6 (refresh): "The requested scope MUST NOT include
// any scope not originally granted by the resource owner". A new token
// narrows the subject token's scope, never widens it.
//
//	subject.scope  // ["orders:read"]
//
// TODO:
//  1. Answer invalid_scope when any requested scope is not in the subject
//     token's scope.
//  2. With no scope requested, keep the subject's scope.
export interface SubjectToken {
	sub: string;
	scope: readonly string[];
}

export type ExchangeResult = { scope: string[] } | { error: "invalid_scope" };

/** requested is the space-delimited scope parameter of the exchange request, if any. */
export function exchange(subject: SubjectToken, requested: string | undefined): ExchangeResult {
	if (requested === undefined) return { scope: [...subject.scope] };
	const scope = requested.split(" ").filter((each) => each !== "");
	if (!scope.every((each) => subject.scope.includes(each))) return { error: "invalid_scope" };
	return { scope };
}
