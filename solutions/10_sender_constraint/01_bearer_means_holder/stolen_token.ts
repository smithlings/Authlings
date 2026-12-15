// A bearer token is like a door key: the API lets in whoever presents it,
// and nothing in the request says who copied it. Tokens leak through access
// logs, proxies, HAR files and crash reports, and every copy works.
//
// Attack: replaying a token found in a leaked access log. RFC 6750 section
// 1.2 defines a bearer token as one where "any party in possession of the
// token (a "bearer") can use the token in any way that any other party in
// possession of it can." The rest of this chapter binds the token to a key.
//
//	new Request(url, { headers: { "x-request-id": id } });
//
// TODO:
//  1. Make replayFromLog send the token it found in the Authorization
//     header. The test expects the API to answer the attacker with 200.
const LOGGED_AUTHORIZATION = /authorization: Bearer (\S+)/i;

export function replayFromLog(logLine: string, url: string): Request {
	const token = LOGGED_AUTHORIZATION.exec(logLine)?.[1];
	if (token === undefined) throw new Error("this log line has no Authorization header");
	return new Request(url, { headers: { authorization: `Bearer ${token}` } });
}
