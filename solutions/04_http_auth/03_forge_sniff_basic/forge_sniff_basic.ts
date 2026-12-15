// Basic credentials look scrambled, but base64 is an encoding: anyone who
// sees the request can turn it back into the password, with no key. On plain
// HTTP that is everyone on the path: the cafe Wi-Fi, a proxy, a mirror port.
// Here you are that eavesdropper, holding one captured request.
//
// RFC 7617 section 4: "The most serious flaw of Basic authentication is that
// it results in the cleartext transmission of the user's password over the
// physical network."
//
//	Buffer.from("aGVsbG8=", "base64").toString("utf8"); // "hello"
//
// TODO:
//  1. Decode the captured header and return the user-id and the password,
//     splitting at the first colon (02).

export interface BasicCredentials {
	readonly userId: string;
	readonly password: string;
}

// The client side: what a browser sends after a Basic challenge.
export function basicHeader(userId: string, password: string): string {
	return `Basic ${Buffer.from(`${userId}:${password}`, "utf8").toString("base64")}`;
}

export function recoverCredentials(capture: string): BasicCredentials | undefined {
	const encoded = /^authorization: *basic +(\S+)\r?$/im.exec(capture)?.[1];
	if (encoded === undefined) return undefined;
	const decoded = Buffer.from(encoded, "base64").toString("utf8");
	const colon = decoded.indexOf(":");
	if (colon === -1) return undefined;
	return { userId: decoded.slice(0, colon), password: decoded.slice(colon + 1) };
}
