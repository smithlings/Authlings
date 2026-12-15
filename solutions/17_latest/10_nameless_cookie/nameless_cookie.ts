// A Set-Cookie with no name is legal: "=__Host-sid=evil" stores a cookie
// whose name is empty and whose value is "__Host-sid=evil". The browser
// sends a nameless cookie as its bare value, so the server receives
// "__Host-sid=evil" and trusts it as a __Host- cookie, set by a plain-http
// page that could never set the real one (a prefix bypass like
// CVE-2022-40958, Firefox).
// RFC 6265bis (draft -22) section 5.7 step 22: "If the cookie-name is empty"
// and the value begins with "__Secure-" or "__Host-" in any case, "abort
// this algorithm and ignore the cookie entirely."
//
//	if (cookie.name === "" && cookie.value === "") return; // step 2
//
// TODO:
//  1. In receive, ignore a nameless cookie whose value starts with
//     "__Secure-" or "__Host-", in any letter case.

export interface Cookie {
	name: string;
	value: string;
	secure: boolean;
	hostOnly: boolean;
	path: string | undefined;
}

export type Jar = Cookie[];

function parse(header: string): Cookie {
	const [pair = "", ...attributes] = header.split(";");
	const eq = pair.indexOf("=");
	// Section 5.6 step 3: no "=" means the whole pair is the value.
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

const startsWith = (text: string, prefix: string): boolean => text.toLowerCase().startsWith(prefix.toLowerCase());

/** Stores a Set-Cookie header the way section 5.7 says, or ignores it. */
export function receive(jar: Jar, header: string, fromSecureOrigin: boolean): void {
	const cookie = parse(header);
	if (cookie.name === "" && cookie.value === "") return;
	if (cookie.secure && !fromSecureOrigin) return;
	if (startsWith(cookie.name, "__Secure-") && !cookie.secure) return;
	if (startsWith(cookie.name, "__Host-") && !(cookie.secure && cookie.hostOnly && cookie.path === "/")) return;
	if (cookie.name === "" && (startsWith(cookie.value, "__Secure-") || startsWith(cookie.value, "__Host-"))) return;
	const old = jar.findIndex((c) => c.name === cookie.name);
	if (old !== -1) jar.splice(old, 1);
	jar.push(cookie);
}

/** The Cookie header for a request (section 5.8.3 step 6). */
export function cookieHeader(jar: Jar, secureRequest: boolean): string {
	return jar
		.filter((cookie) => secureRequest || !cookie.secure)
		.map((cookie) => (cookie.name === "" ? cookie.value : `${cookie.name}=${cookie.value}`))
		.join("; ");
}
