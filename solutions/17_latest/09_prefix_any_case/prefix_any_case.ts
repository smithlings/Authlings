// A cookie named "__Secure-..." must have been set with Secure, and one
// named "__Host-..." with Secure, Path=/ and no Domain, so a server can trust
// where it came from. Many servers read cookie names case-insensitively, so
// a browser that checks the prefix case-sensitively lets an attacker plant
// "__SeCuRe-SID=evil" without Secure, and the server takes it for the real
// one. RFC 6265bis (draft -22) section 5.4: "UAs MUST match cookie name
// prefixes case-insensitively."
//
//	name.toLowerCase().startsWith("__host-")
//
// TODO:
//  1. Make hasPrefix match the prefix in any letter case.

export interface Cookie {
	name: string;
	value: string;
	secure: boolean;
	/** True when the Set-Cookie had no Domain attribute (section 5.7 step 10). */
	hostOnly: boolean;
	/** The Path attribute as given, or undefined when there was none. */
	path: string | undefined;
}

/** Parses a Set-Cookie value far enough for the prefix rules (section 5.6). */
export function parseSetCookie(header: string): Cookie {
	const [pair = "", ...attributes] = header.split(";");
	const eq = pair.indexOf("=");
	const cookie: Cookie = {
		name: eq === -1 ? "" : pair.slice(0, eq).trim(),
		value: (eq === -1 ? pair : pair.slice(eq + 1)).trim(),
		secure: false,
		hostOnly: true,
		path: undefined,
	};
	for (const attribute of attributes) {
		const [name = "", value = ""] = attribute.split("=", 2).map((part) => part.trim());
		const key = name.toLowerCase();
		if (key === "secure") cookie.secure = true;
		if (key === "domain") cookie.hostOnly = false;
		if (key === "path") cookie.path = value;
	}
	return cookie;
}

function hasPrefix(name: string, prefix: string): boolean {
	return name.toLowerCase().startsWith(prefix.toLowerCase());
}

/** Whether the browser stores the cookie (section 5.7 steps 13, 20 and 21). */
export function accept(cookie: Cookie, fromSecureOrigin: boolean): boolean {
	if (cookie.secure && !fromSecureOrigin) return false;
	if (hasPrefix(cookie.name, "__Secure-") && !cookie.secure) return false;
	if (hasPrefix(cookie.name, "__Host-") && !(cookie.secure && cookie.hostOnly && cookie.path === "/")) return false;
	return true;
}
