// Tokens travel in URLs, cookies and headers. Standard base64 (RFC 4648
// section 4) uses "+", "/" and "=" padding, and each of those means
// something in a URL: a "+" in a query string decodes as a space, "/" splits
// a path, "=" separates a name from its value. A token that changes on the
// way in no longer matches its signature, or worse, matches someone else's
// after a lenient decoder. base64url (RFC 4648 section 5) swaps the 62nd and
// 63rd characters for "-" and "_", and JOSE drops the padding.
//
// RFC 7515 section 2: "Base64 encoding using the URL- and filename-safe
// character set defined in Section 5 of RFC 4648 [RFC4648], with all
// trailing '=' characters omitted".
//
//	"a+b+c".replaceAll("+", "-"); // "a-b-c"; replace() changes only the first
//
// TODO:
//  1. Turn the base64 text into base64url: "+" to "-", "/" to "_", and no
//     trailing "=".
export function base64url(bytes: Uint8Array): string {
	return Buffer.from(bytes).toString("base64").replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
