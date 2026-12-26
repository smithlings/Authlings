// `htm` is the HTTP method the proof was made for. Without the check, a
// proof made for a harmless GET also works for a DELETE on the same URI.
// Methods are case-sensitive, so "get" is not GET.
//
// Attack: a proof captured from a GET (in a proxy log) is replayed within
// its lifetime as DELETE /accounts/42. RFC 9449 section 4.3, check 8: "The
// htm claim matches the HTTP method of the current request." RFC 9110
// section 9.1: "The method token is case-sensitive".
//
//	request.method  // "DELETE", as the client sent it
//
// TODO:
//  1. In checkTarget, refuse a proof whose htm differs from the request's
//     method.
type Json = Record<string, unknown>;

/** Throws unless the proof was made for this method and this URI. origin is configured. */
export function checkTarget(proofClaims: Json, request: Request, origin: string): void {
	if (proofClaims.htm !== request.method) throw new Error("DPoP proof htm does not match the request method");
	if (proofClaims.htu !== `${origin}${new URL(request.url).pathname}`) throw new Error("DPoP proof htu does not match this request");
}
