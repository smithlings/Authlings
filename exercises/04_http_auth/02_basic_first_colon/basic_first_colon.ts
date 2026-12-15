// I AM NOT DONE

// Basic credentials are base64 of "user-id:password". A user-id cannot hold
// a colon, but a password can. Splitting at every colon keeps only the text
// up to the second one, so "river:correct-horse-battery-staple" reaches the
// password check as "river", and every password that starts "river:" looks
// the same to the server.
//
// RFC 7617 section 2: "the first colon in a user-pass string separates
// user-id and password from one another; text after the first colon is part
// of the password."
//
//	const at = address.indexOf("@"); // -1 when there is none
//	const domain = address.slice(at + 1);
//
// TODO:
//  1. Split the decoded text at the first colon only. Return undefined when
//     there is no colon at all.

export interface BasicCredentials {
	readonly userId: string;
	readonly password: string;
}

// RFC 7617 section 2 uses token68 (RFC 9110 section 11.2) holding base64.
const BASIC = /^basic +([A-Za-z0-9+/]+={0,2})$/i;

export function parseBasic(header: string): BasicCredentials | undefined {
	const encoded = BASIC.exec(header)?.[1];
	if (encoded === undefined) return undefined;
	const decoded = Buffer.from(encoded, "base64").toString("utf8");
	const [userId, password] = decoded.split(":");
	if (userId === undefined || password === undefined) return undefined;
	return { userId, password };
}
