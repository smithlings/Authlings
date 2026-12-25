import assert from "node:assert/strict";
import { test } from "node:test";
import * as fc from "fast-check";
import {
	Browser,
	CookieJar,
	type CookieOutcome,
	type CookieSource,
	corsCheck,
	corsUnsafeHeaderNames,
	defaultPath,
	domainMatches,
	type Handler,
	isSafelistedRequestHeader,
	isSecureUrl,
	parseCookieDate,
	parseSetCookie,
	pathMatches,
	Sites,
} from "./browser.ts";
import { createClock } from "./clock.ts";

const start = Date.UTC(2026, 11, 1);
const DAY = 86_400_000;
const APP = "https://app.example.com";
const EVIL = "https://evil.example";

function jar(): { jar: CookieJar; clock: ReturnType<typeof createClock> } {
	const clock = createClock(start);
	return { jar: new CookieJar(clock), clock };
}

function source(url: string, overrides: Partial<CookieSource> = {}): CookieSource {
	return { url: new URL(url), api: "http", sameSite: true, topLevelNavigation: true, ...overrides };
}

function get(j: CookieJar, url: string, overrides: Partial<CookieSource & { method: string }> = {}): string {
	return j.retrieve({ url: new URL(url), api: "http", sameSite: true, topLevelNavigation: true, method: "GET", ...overrides });
}

function reason(outcome: CookieOutcome): string {
	return outcome.outcome === "ignored" ? outcome.reason : outcome.outcome;
}

const ok: Handler = async () => new Response("ok");

function setCookies(...cookies: string[]): Handler {
	return async () => {
		const headers = new Headers();
		for (const c of cookies) headers.append("set-cookie", c);
		return new Response("ok", { headers });
	};
}

function browser(servers: Record<string, Handler> = {}, options: { maxRedirects?: number; publicSuffixes?: string[] } = {}): Browser {
	const b = new Browser({ clock: createClock(start), ...options });
	for (const [origin, handler] of Object.entries(servers)) b.serve(origin, handler);
	return b;
}

function last(b: Browser): NonNullable<Browser["history"][number]> {
	const entry = b.history.at(-1);
	assert.ok(entry, "a request was sent");
	return entry;
}

// parseSetCookie, RFC 6265bis section 5.6

test("parseSetCookie splits the pair at the first = and the attributes at each ;", () => {
	assert.deepEqual(parseSetCookie("sid=a=b; Path=/; Secure"), {
		name: "sid",
		value: "a=b",
		attributes: [
			{ name: "Path", value: "/" },
			{ name: "Secure", value: "" },
		],
	});
});

test("parseSetCookie treats a pair without = as a nameless value", () => {
	assert.deepEqual(parseSetCookie("token"), { name: "", value: "token", attributes: [] });
	assert.deepEqual(parseSetCookie("=token"), { name: "", value: "token", attributes: [] });
});

test("parseSetCookie trims spaces and tabs around names and values but keeps inner whitespace", () => {
	assert.deepEqual(parseSetCookie(" \tsid \t=\t a b \t;  Max-Age = 60 "), {
		name: "sid",
		value: "a b",
		attributes: [{ name: "Max-Age", value: "60" }],
	});
});

test("parseSetCookie ignores the whole string when it holds a control character other than tab", () => {
	for (const code of [0x00, 0x01, 0x08, 0x0a, 0x0d, 0x1f, 0x7f]) {
		assert.equal(parseSetCookie(`sid=a${String.fromCharCode(code)}b`), undefined, `0x${code.toString(16)}`);
		assert.equal(parseSetCookie(`sid=ab; Path=/${String.fromCharCode(code)}`), undefined, `attribute 0x${code.toString(16)}`);
	}
	assert.equal(parseSetCookie("sid=a\tb")?.value, "a\tb");
});

test("parseSetCookie refuses characters that are not octets", () => {
	assert.equal(parseSetCookie("sid=\u0100"), undefined);
	assert.equal(parseSetCookie("sid=\u00ff")?.value, "\u00ff");
});

test("parseSetCookie accepts a name and value of 4096 octets together and refuses 4097", () => {
	assert.ok(parseSetCookie(`a=${"v".repeat(4095)}`));
	assert.equal(parseSetCookie(`a=${"v".repeat(4096)}`), undefined);
});

test("parseSetCookie drops an attribute value over 1024 octets and keeps the rest", () => {
	assert.deepEqual(parseSetCookie(`a=b; Path=/${"p".repeat(1023)}`)?.attributes.length, 1);
	assert.deepEqual(parseSetCookie(`a=b; Path=/${"p".repeat(1024)}; Secure`)?.attributes, [{ name: "Secure", value: "" }]);
});

test("parseSetCookie keeps empty and unknown attributes for the jar to ignore", () => {
	assert.deepEqual(parseSetCookie("a=b;;Flavour=x;")?.attributes, [
		{ name: "", value: "" },
		{ name: "Flavour", value: "x" },
		{ name: "", value: "" },
	]);
});

test("property: parseSetCookie never throws, and names and values carry no ; and no outer whitespace", async () => {
	await fc.assert(
		fc.property(fc.string({ unit: "binary" }), (input) => {
			const parsed = parseSetCookie(input);
			if (parsed === undefined) return;
			for (const s of [parsed.name, parsed.value]) {
				assert.ok(!s.includes(";"));
				assert.equal(s, s.replace(/^[ \t]+|[ \t]+$/g, ""));
			}
			assert.ok(!parsed.name.includes("="));
		}),
	);
});

test("property: a token name and a cookie-octet value survive parsing unchanged", async () => {
	const token = fc.stringMatching(/^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,20}$/);
	const octets = fc.stringMatching(/^[!#-+\--:<-[\]-~]{0,40}$/);
	await fc.assert(
		fc.property(token, octets, (name, value) => {
			const parsed = parseSetCookie(`${name}=${value}; Path=/`);
			assert.equal(parsed?.name, name);
			assert.equal(parsed?.value, value);
		}),
	);
});

// parseCookieDate, RFC 6265bis section 5.1.1

test("parseCookieDate reads the three historical date formats", () => {
	const expected = Date.UTC(1994, 10, 6, 8, 49, 37);
	assert.equal(parseCookieDate("Sun, 06 Nov 1994 08:49:37 GMT"), expected);
	assert.equal(parseCookieDate("Sunday, 06-Nov-94 08:49:37 GMT"), expected);
	assert.equal(parseCookieDate("Sun Nov  6 08:49:37 1994"), expected);
});

test("parseCookieDate maps two-digit years 70-99 to 19xx and 00-69 to 20xx", () => {
	assert.equal(parseCookieDate("1 Jan 70 00:00:00"), Date.UTC(1970, 0, 1));
	assert.equal(parseCookieDate("1 Jan 99 00:00:00"), Date.UTC(1999, 0, 1));
	assert.equal(parseCookieDate("1 Jan 00 00:00:00"), Date.UTC(2000, 0, 1));
	assert.equal(parseCookieDate("1 Jan 69 00:00:00"), Date.UTC(2069, 0, 1));
});

test("parseCookieDate matches months by their first three letters, in any case", () => {
	assert.equal(parseCookieDate("6 NOVEMBER 1994 08:49:37"), Date.UTC(1994, 10, 6, 8, 49, 37));
	assert.equal(parseCookieDate("6 nov 1994 08:49:37"), Date.UTC(1994, 10, 6, 8, 49, 37));
	assert.equal(parseCookieDate("6 no 1994 08:49:37"), undefined);
});

test("parseCookieDate takes the first token of each kind and ignores trailing junk in a token", () => {
	assert.equal(parseCookieDate("08:49:37x 6th Nov 1994z 2000"), Date.UTC(1994, 10, 6, 8, 49, 37));
});

test("parseCookieDate refuses missing parts and out-of-range fields", () => {
	for (const bad of [
		"",
		"Nov 1994 08:49:37",
		"6 Nov 08:49:37",
		"6 1994 08:49:37",
		"6 Nov 1994",
		"0 Nov 1994 08:49:37",
		"32 Jan 1994 08:49:37",
		"6 Nov 1600 08:49:37",
		"6 Nov 1994 24:00:00",
		"6 Nov 1994 23:60:00",
		"6 Nov 1994 23:59:60",
		"30 Feb 2026 00:00:00",
		"31 Apr 2026 00:00:00",
	]) {
		assert.equal(parseCookieDate(bad), undefined, bad);
	}
	assert.equal(parseCookieDate("6 Nov 1601 23:59:59"), Date.UTC(1601, 10, 6, 23, 59, 59));
	assert.equal(parseCookieDate("29 Feb 2028 00:00:00"), Date.UTC(2028, 1, 29));
});

test("property: every date written by toUTCString parses back to its second", async () => {
	await fc.assert(
		fc.property(fc.date({ min: new Date(Date.UTC(1601, 0, 1)), max: new Date(Date.UTC(9999, 11, 31)), noInvalidDate: true }), (date) => {
			assert.equal(parseCookieDate(date.toUTCString()), Math.floor(date.getTime() / 1000) * 1000);
		}),
	);
});

// Domain and path matching, RFC 6265bis sections 5.1.3 and 5.1.4

test("domainMatches accepts the domain itself and subdomains at a dot boundary only", () => {
	assert.ok(domainMatches("example.com", "example.com"));
	assert.ok(domainMatches("app.example.com", "example.com"));
	assert.ok(domainMatches("a.b.example.com", "example.com"));
	assert.ok(!domainMatches("badexample.com", "example.com"));
	assert.ok(!domainMatches("example.com", "app.example.com"));
	assert.ok(!domainMatches("example.com", ""));
});

test("domainMatches never suffix-matches an IP address", () => {
	assert.ok(domainMatches("192.0.2.1", "192.0.2.1"));
	assert.ok(!domainMatches("192.0.2.1", "0.2.1"));
	assert.ok(!domainMatches("[2001:db8::1]", "db8::1]"));
});

test("defaultPath is the request path up to its last /", () => {
	const cases: [string, string][] = [
		["https://a.example", "/"],
		["https://a.example/", "/"],
		["https://a.example/login", "/"],
		["https://a.example/account/login", "/account"],
		["https://a.example/account/", "/account"],
		["https://a.example/a/b/c?x=/y", "/a/b"],
	];
	for (const [url, expected] of cases) assert.equal(defaultPath(new URL(url)), expected, url);
});

test("pathMatches: equal, a prefix ending in /, or a prefix followed by /", () => {
	assert.ok(pathMatches("/admin", "/admin"));
	assert.ok(pathMatches("/admin/users", "/admin"));
	assert.ok(pathMatches("/admin/users", "/admin/"));
	assert.ok(pathMatches("/anything", "/"));
	assert.ok(!pathMatches("/administrator", "/admin"));
	assert.ok(!pathMatches("/admin", "/admin/"));
	assert.ok(!pathMatches("/", "/admin"));
});

test("property: a path matches itself, its ancestors at / boundaries, and / matches every path", async () => {
	const segment = fc.stringMatching(/^[a-z0-9._-]{1,8}$/);
	await fc.assert(
		fc.property(fc.array(segment, { minLength: 1, maxLength: 5 }), fc.nat(), (segments, cut) => {
			const path = `/${segments.join("/")}`;
			const ancestor = `/${segments.slice(0, cut % segments.length).join("/")}`;
			assert.ok(pathMatches(path, path));
			assert.ok(pathMatches(path, "/"));
			assert.ok(pathMatches(path, ancestor));
			assert.ok(!pathMatches(path, `${path}x`));
		}),
	);
});

test("property: a host domain-matches every domain made of its trailing labels and nothing longer", async () => {
	const label = fc.stringMatching(/^[a-z][a-z0-9-]{0,6}$/);
	await fc.assert(
		fc.property(fc.array(label, { minLength: 2, maxLength: 5 }), fc.nat(), (labels, cut) => {
			const host = labels.join(".");
			const domain = labels.slice(cut % labels.length).join(".");
			assert.ok(domainMatches(host, domain));
			assert.ok(!domainMatches(domain === host ? host : domain, `x${host}`));
			assert.ok(!domainMatches(`x${host}`, host));
		}),
	);
});

test("isSecureUrl: https and loopback hosts are secure, other http is not", () => {
	for (const url of ["https://app.example.com", "http://localhost:3000", "http://api.localhost", "http://127.0.0.1", "http://[::1]"]) {
		assert.ok(isSecureUrl(new URL(url)), url);
	}
	for (const url of ["http://app.example.com", "http://192.0.2.1", "http://localhost.example"]) {
		assert.ok(!isSecureUrl(new URL(url)), url);
	}
});

// Sites

test("every single label is a public suffix; multi-label suffixes are configured", () => {
	const sites = new Sites(["GitHub.io"]);
	assert.ok(sites.isPublicSuffix("com"));
	assert.ok(sites.isPublicSuffix("example"));
	assert.ok(sites.isPublicSuffix("github.io"));
	assert.ok(!sites.isPublicSuffix("example.com"));
	assert.ok(!sites.isPublicSuffix(""));
	assert.ok(!sites.isPublicSuffix("192.0.2.1"));
	assert.ok(!new Sites().isPublicSuffix("github.io"));
});

test("registrableDomain is the public suffix plus one label", () => {
	const sites = new Sites(["github.io"]);
	assert.equal(sites.registrableDomain("app.example.com"), "example.com");
	assert.equal(sites.registrableDomain("example.com"), "example.com");
	assert.equal(sites.registrableDomain("evil.example"), "evil.example");
	assert.equal(sites.registrableDomain("alice.github.io"), "alice.github.io");
	assert.equal(sites.registrableDomain("github.io"), undefined);
	assert.equal(sites.registrableDomain("com"), undefined);
	assert.equal(sites.registrableDomain("192.0.2.1"), undefined);
	assert.equal(sites.registrableDomain(""), undefined);
	assert.equal(sites.registrableDomain("a.b.alice.github.io"), "alice.github.io");
});

test("sameSite compares scheme and registrable domain, ignoring ports and subdomains", () => {
	const sites = new Sites(["github.io"]);
	assert.ok(sites.sameSite(APP, new URL("https://login.example.com/x")));
	assert.ok(sites.sameSite(APP, new URL("https://app.example.com:8443/")));
	assert.ok(!sites.sameSite(APP, new URL("http://app.example.com/")), "schemeful: http and https are different sites");
	assert.ok(!sites.sameSite(APP, new URL("https://example.org/")));
	assert.ok(!sites.sameSite("https://alice.github.io", new URL("https://mallory.github.io/")));
	assert.ok(sites.sameSite("https://192.0.2.1", new URL("https://192.0.2.1:444/")));
	assert.ok(!sites.sameSite("https://192.0.2.1", new URL("https://192.0.2.2/")));
	assert.ok(!sites.sameSite("null", new URL(APP)));
});

// CookieJar.receive, RFC 6265bis section 5.7

test("a plain cookie is host-only, session, default path, Default SameSite", () => {
	const { jar: j } = jar();
	const outcome = j.receive("sid=abc", source("https://app.example.com/account/login"));
	assert.equal(outcome.outcome, "stored");
	assert.deepEqual(j.list(), [
		{
			name: "sid",
			value: "abc",
			domain: "app.example.com",
			path: "/account",
			hostOnly: true,
			secure: false,
			httpOnly: false,
			sameSite: "Default",
			persistent: false,
			expires: Number.POSITIVE_INFINITY,
			created: start,
		},
	]);
});

test("a malformed or empty cookie is ignored", () => {
	const { jar: j } = jar();
	assert.equal(reason(j.receive("sid=a\nb", source(APP))), "malformed");
	assert.equal(reason(j.receive("=", source(APP))), "empty");
	assert.equal(reason(j.receive(" ; Secure", source(APP))), "empty");
	assert.deepEqual(j.list(), []);
});

test("Max-Age sets the expiry and wins over Expires in either order", () => {
	const { jar: j } = jar();
	const later = new Date(start + 10 * DAY).toUTCString();
	j.receive(`a=1; Expires=${later}; Max-Age=60`, source(APP));
	j.receive(`b=1; Max-Age=60; Expires=${later}`, source(APP));
	for (const c of j.list()) {
		assert.equal(c.expires, start + 60_000, c.name);
		assert.ok(c.persistent);
	}
});

test("the last valid Expires wins, and an invalid Max-Age or Expires is ignored", () => {
	const { jar: j } = jar();
	const one = new Date(start + DAY).toUTCString();
	const two = new Date(start + 2 * DAY).toUTCString();
	j.receive(`a=1; Expires=${one}; Expires=${two}; Expires=never`, source(APP));
	j.receive(`b=1; Max-Age=6O; Max-Age=; Max-Age=+5; Max-Age=--5`, source(APP));
	const [a, b] = j.list();
	assert.equal(a?.expires, start + 2 * DAY);
	assert.equal(b?.expires, Number.POSITIVE_INFINITY);
	assert.equal(b?.persistent, false);
});

test("lifetimes are capped at 400 days (section 5.5)", () => {
	const { jar: j } = jar();
	j.receive("a=1; Max-Age=999999999999999999999", source(APP));
	j.receive(`b=1; Expires=${new Date(start + 1000 * DAY).toUTCString()}`, source(APP));
	j.receive(`c=1; Max-Age=${400 * 86_400}`, source(APP));
	for (const c of j.list()) assert.equal(c.expires, start + 400 * DAY, c.name);
});

test("Max-Age=0, a negative Max-Age, or a past Expires removes the cookie", () => {
	const { jar: j } = jar();
	j.receive("a=1", source(APP));
	j.receive("b=1", source(APP));
	j.receive("c=1", source(APP));
	assert.equal(reason(j.receive("a=; Max-Age=0", source(APP))), "removed");
	assert.equal(reason(j.receive("b=; Max-Age=-1", source(APP))), "removed");
	assert.equal(reason(j.receive("c=; Expires=Thu, 01 Jan 1970 00:00:00 GMT", source(APP))), "removed");
	assert.equal(reason(j.receive("d=; Max-Age=0", source(APP))), "removed");
	assert.deepEqual(j.list(), []);
});

test("a cookie is gone at its expiry instant on the virtual clock", () => {
	const { jar: j, clock } = jar();
	j.receive("sid=1; Max-Age=60", source(APP));
	clock.advance(59_999);
	assert.equal(get(j, APP), "sid=1");
	clock.advance(1);
	assert.equal(get(j, APP), "");
	assert.deepEqual(j.list(), []);
});

test("a Domain attribute makes the cookie reach subdomains; a leading dot and case are ignored", () => {
	const { jar: j } = jar();
	j.receive("a=1; Domain=.Example.COM", source(APP));
	const [cookie] = j.list();
	assert.equal(cookie?.domain, "example.com");
	assert.equal(cookie?.hostOnly, false);
	assert.equal(get(j, "https://example.com/"), "a=1");
	assert.equal(get(j, "https://other.example.com/"), "a=1");
	assert.equal(get(j, "https://example.org/"), "");
});

test("a host-only cookie is not sent to subdomains or the parent", () => {
	const { jar: j } = jar();
	j.receive("a=1", source(APP));
	assert.equal(get(j, APP), "a=1");
	assert.equal(get(j, "https://api.app.example.com/"), "");
	assert.equal(get(j, "https://example.com/"), "");
});

test("the last Domain attribute wins, and an empty one means host-only", () => {
	const { jar: j } = jar();
	j.receive("a=1; Domain=evil.example; Domain=example.com", source(APP));
	j.receive("b=1; Domain=example.com; Domain=", source(APP));
	const [a, b] = j.list();
	assert.equal(a?.domain, "example.com");
	assert.equal(b?.hostOnly, true);
});

test("a Domain that does not cover the request host is refused", () => {
	const { jar: j } = jar();
	assert.equal(reason(j.receive("a=1; Domain=evil.example", source(APP))), "domain-mismatch");
	assert.equal(reason(j.receive("a=1; Domain=api.app.example.com", source(APP))), "domain-mismatch");
	assert.equal(reason(j.receive("a=1; Domain=xample.com", source(APP))), "domain-mismatch");
});

test("a Domain that is a public suffix is refused, unless it is the host itself", () => {
	const { jar: j } = jar();
	assert.equal(reason(j.receive("a=1; Domain=com", source(APP))), "public-suffix");
	const gh = new CookieJar(createClock(start), new Sites(["github.io"]));
	assert.equal(reason(gh.receive("a=1; Domain=github.io", source("https://alice.github.io/"))), "public-suffix");
	assert.equal(reason(gh.receive("a=1; Domain=github.io", source("https://github.io/"))), "stored");
	assert.equal(gh.list()[0]?.hostOnly, true);
});

test("a Domain with a non-ASCII character is refused", () => {
	const { jar: j } = jar();
	assert.equal(reason(j.receive("a=1; Domain=\u00e9xample.com", source(APP))), "domain-not-ascii");
});

test("a Path attribute must start with /, otherwise the default path is used; the last one wins", () => {
	const { jar: j } = jar();
	j.receive("a=1; Path=relative", source("https://app.example.com/account/x"));
	j.receive("b=1; Path=/one; Path=/two", source(APP));
	j.receive("c=1; Path=", source("https://app.example.com/account/x"));
	assert.deepEqual(
		j.list().map((c) => c.path),
		["/account", "/two", "/account"],
	);
});

test("Secure is refused from an insecure origin and accepted from https or loopback", () => {
	const { jar: j } = jar();
	assert.equal(reason(j.receive("a=1; Secure", source("http://app.example.com/"))), "secure-from-insecure");
	assert.equal(reason(j.receive("a=1; secure", source(APP))), "stored");
	assert.equal(reason(j.receive("a=1; Secure", source("http://localhost:3000/"))), "stored");
});

test("a Secure cookie is sent only over a secure connection", () => {
	const { jar: j } = jar();
	j.receive("a=1; Secure; Domain=example.com; SameSite=None", source(APP));
	assert.equal(get(j, APP), "a=1");
	assert.equal(get(j, "http://app.example.com/"), "");
});

test("an insecure origin cannot overlay a Secure cookie of the same name (section 5.7 step 16)", () => {
	const { jar: j } = jar();
	j.receive("sid=good; Secure; Path=/login", source("https://app.example.com/login"));
	const http = "http://app.example.com/login/x";
	assert.equal(reason(j.receive("sid=evil; Path=/login", source(http))), "overlays-secure");
	assert.equal(reason(j.receive("sid=evil; Path=/login/en", source(http))), "overlays-secure");
	assert.equal(reason(j.receive("sid=evil; Domain=example.com; Path=/login", source(http))), "overlays-secure");
	assert.equal(reason(j.receive("sid=evil; Path=/", source(http))), "stored");
	assert.equal(reason(j.receive("other=x; Path=/login", source(http))), "stored");
	assert.equal(reason(j.receive("sid=evil; Path=/login", source("http://example.org/login"))), "stored");
});

test("HttpOnly hides a cookie from script and cannot be set from script", () => {
	const { jar: j } = jar();
	j.receive("sid=1; HttpOnly", source(APP));
	j.receive("theme=dark", source(APP));
	assert.equal(get(j, APP), "sid=1; theme=dark");
	assert.equal(get(j, APP, { api: "script" }), "theme=dark");
	assert.equal(reason(j.receive("x=1; HttpOnly", source(APP, { api: "script" }))), "httponly-from-script");
});

test("script cannot overwrite an HttpOnly cookie, but HTTP can", () => {
	const { jar: j } = jar();
	j.receive("sid=1; HttpOnly", source(APP));
	assert.equal(reason(j.receive("sid=2", source(APP, { api: "script" }))), "overwrites-httponly");
	assert.equal(reason(j.receive("sid=3", source(APP))), "stored");
	assert.equal(get(j, APP), "sid=3");
});

test("SameSite values are case-insensitive; an unknown value means Default", () => {
	const { jar: j } = jar();
	const values: [string, string][] = [
		["SameSite=strict", "Strict"],
		["SameSite=LAX", "Lax"],
		["SameSite=None; Secure", "None"],
		["SameSite=Bogus", "Default"],
		["SameSite", "Default"],
		["SameSite=Strict; SameSite=Lax", "Lax"],
		["SameSite=Strict; SameSite=Bogus", "Default"],
	];
	for (const [attributes, expected] of values) {
		const outcome = j.receive(`c=1; ${attributes}`, source(APP));
		assert.equal(outcome.outcome === "stored" ? outcome.cookie.sameSite : outcome.outcome, expected, attributes);
	}
});

test("SameSite=None needs Secure", () => {
	const { jar: j } = jar();
	assert.equal(reason(j.receive("a=1; SameSite=None", source(APP))), "samesite-none-insecure");
	assert.equal(reason(j.receive("a=1; SameSite=None; Secure", source(APP))), "stored");
});

test("a cross-site subresource response cannot set a Strict, Lax or Default cookie, only None", () => {
	const { jar: j } = jar();
	const cross = source(APP, { sameSite: false, topLevelNavigation: false });
	assert.equal(reason(j.receive("a=1; SameSite=Strict", cross)), "samesite-cross-site");
	assert.equal(reason(j.receive("a=1; SameSite=Lax", cross)), "samesite-cross-site");
	assert.equal(reason(j.receive("a=1", cross)), "samesite-cross-site");
	assert.equal(reason(j.receive("a=1; SameSite=None; Secure", cross)), "stored");
	const crossNavigation = source(APP, { sameSite: false, topLevelNavigation: true });
	assert.equal(reason(j.receive("b=1; SameSite=Strict", crossNavigation)), "stored");
});

test("__Secure- needs Secure, matched case-insensitively (section 5.4)", () => {
	const { jar: j } = jar();
	for (const name of ["__Secure-sid", "__secure-sid", "__SECURE-sid"]) {
		assert.equal(reason(j.receive(`${name}=1; Domain=example.com`, source(APP))), "secure-prefix", name);
		assert.equal(reason(j.receive(`${name}=1; Domain=example.com; Secure`, source(APP))), "stored", name);
	}
});

test("__Host- needs Secure, no Domain and an explicit Path=/, matched case-insensitively", () => {
	const { jar: j } = jar();
	const refused = [
		"__Host-SID=1",
		"__host-SID=1; Secure",
		"__host-SID=1; Domain=app.example.com",
		"__HOST-SID=1; Domain=app.example.com; Path=/",
		"__Host-SID=1; Secure; Domain=app.example.com; Path=/",
		"__Host-SID=1; Secure; Path=/account",
	];
	for (const header of refused) assert.equal(reason(j.receive(header, source(APP))), "host-prefix", header);
	for (const header of ["__Host-SID=1; Secure; Path=/", "__host-SID=1; Secure; Path=/", "__HOST-SID=1; Secure; Path=/"]) {
		assert.equal(reason(j.receive(header, source(APP))), "stored", header);
	}
	assert.equal(reason(j.receive("__Host-SID=1; Secure; Path=", source(APP))), "stored", "an empty Path falls back to the default path /");
});

test("a nameless cookie whose value starts with a prefix is refused", () => {
	const { jar: j } = jar();
	assert.equal(reason(j.receive("__Host-sid=1", source(APP, {}))), "host-prefix");
	assert.equal(reason(j.receive("=__Host-sid=1", source(APP))), "prefix-in-value");
	assert.equal(reason(j.receive("__secure-x", source(APP))), "prefix-in-value");
});

test("a cookie with the same name, domain and path replaces the old one and keeps its creation time", () => {
	const { jar: j, clock } = jar();
	j.receive("sid=1", source(APP));
	clock.advance(1000);
	j.receive("sid=2", source(APP));
	assert.deepEqual(
		j.list().map((c) => [c.value, c.created]),
		[["2", start]],
	);
});

test("same name with another path or domain is a second cookie, and both are sent", () => {
	const { jar: j } = jar();
	j.receive("sid=host", source(APP));
	j.receive("sid=parent; Domain=example.com", source(APP));
	j.receive("sid=deep; Path=/account", source(APP));
	assert.equal(j.list().length, 3);
	assert.equal(get(j, "https://app.example.com/account/x"), "sid=deep; sid=host; sid=parent");
});

// CookieJar.retrieve, RFC 6265bis section 5.8.3

test("cookies are sent only to paths that path-match", () => {
	const { jar: j } = jar();
	j.receive("a=1; Path=/admin", source(APP));
	assert.equal(get(j, "https://app.example.com/admin"), "a=1");
	assert.equal(get(j, "https://app.example.com/admin/users"), "a=1");
	assert.equal(get(j, "https://app.example.com/administrator"), "");
	assert.equal(get(j, "https://app.example.com/"), "");
});

test("longer paths come first, then earlier creation, then insertion order", () => {
	const { jar: j, clock } = jar();
	j.receive("b=1", source(APP));
	clock.advance(1);
	j.receive("a=1", source(APP));
	j.receive("c=1", source(APP));
	j.receive("d=1; Path=/x", source(APP));
	assert.equal(get(j, "https://app.example.com/x"), "d=1; b=1; a=1; c=1");
});

test("a nameless cookie is serialized as its value alone", () => {
	const { jar: j } = jar();
	j.receive("token", source(APP));
	j.receive("sid=1", source(APP));
	assert.equal(get(j, APP), "token; sid=1");
});

test("SameSite delivery: Strict only same-site; Lax and Default also on cross-site top-level safe methods; None always", () => {
	const { jar: j } = jar();
	j.receive("strict=1; SameSite=Strict", source(APP));
	j.receive("lax=1; SameSite=Lax", source(APP));
	j.receive("default=1", source(APP));
	j.receive("none=1; SameSite=None; Secure", source(APP));
	const sameSite = get(j, APP, { sameSite: true, topLevelNavigation: false, method: "POST" });
	assert.equal(sameSite, "strict=1; lax=1; default=1; none=1");
	for (const method of ["GET", "HEAD", "OPTIONS", "TRACE"]) {
		assert.equal(get(j, APP, { sameSite: false, topLevelNavigation: true, method }), "lax=1; default=1; none=1", method);
	}
	for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
		assert.equal(get(j, APP, { sameSite: false, topLevelNavigation: true, method }), "none=1", method);
	}
	assert.equal(get(j, APP, { sameSite: false, topLevelNavigation: false, method: "GET" }), "none=1");
	assert.equal(get(j, APP, { sameSite: false, topLevelNavigation: true, method: "GET", api: "script" }), "none=1");
});

test("property: the jar never stores a __Host- cookie that is shared, insecure or path-scoped", async () => {
	const attribute = fc.constantFrom("Secure", "Path=/", "Path=/a", "Domain=example.com", "HttpOnly", "SameSite=Lax", "Max-Age=60");
	const prefix = fc.constantFrom("__Host-", "__host-", "__HOST-", "__Secure-", "__secure-", "");
	await fc.assert(
		fc.property(prefix, fc.array(attribute, { maxLength: 6 }), fc.boolean(), (p, attributes, https) => {
			const { jar: j } = jar();
			const url = https ? APP : "http://app.example.com";
			j.receive([`${p}sid=1`, ...attributes].join("; "), source(url));
			for (const c of j.list()) {
				const lower = c.name.toLowerCase();
				if (lower.startsWith("__host-")) {
					assert.ok(c.secure && c.hostOnly && c.path === "/" && attributes.some((a) => a.startsWith("Path=")));
				}
				if (lower.startsWith("__secure-")) assert.ok(c.secure);
				if (c.secure) assert.ok(https);
			}
		}),
	);
});

test("property: whatever is stored is returned to a request on its own host and path", async () => {
	const name = fc.stringMatching(/^[a-z]{1,8}$/);
	const value = fc.stringMatching(/^[A-Za-z0-9]{0,8}$/);
	await fc.assert(
		fc.property(name, value, fc.boolean(), fc.boolean(), (n, v, secure, httpOnly) => {
			const { jar: j } = jar();
			const outcome = j.receive(`${n}=${v}; Path=/${secure ? "; Secure" : ""}${httpOnly ? "; HttpOnly" : ""}`, source(APP));
			assert.equal(outcome.outcome, "stored");
			assert.equal(get(j, `${APP}/any/path`), `${n}=${v}`);
			assert.equal(get(j, `${APP}/`, { api: "script" }), httpOnly ? "" : `${n}=${v}`);
		}),
	);
});

// Browser: servers, navigation, redirects

test("serve takes an http or https origin once", () => {
	const b = browser();
	b.serve(APP, ok);
	for (const bad of [
		"https://app.example.com/",
		"https://app.example.com/path",
		"ftp://files.example",
		"app.example.com",
		"HTTPS://APP.example.com",
	]) {
		assert.throws(() => b.serve(bad, ok), TypeError, bad);
	}
	assert.throws(() => b.serve(APP, ok), /already registered/);
});

test("maxRedirects must be a whole number from 0", () => {
	for (const bad of [-1, 1.5, Number.NaN]) {
		assert.throws(() => new Browser({ clock: createClock(start), maxRedirects: bad }), RangeError, String(bad));
	}
});

test("a request to an origin with no server, or to a non-http URL, is a TypeError", async () => {
	const b = browser({ [APP]: ok });
	await assert.rejects(b.open("https://nobody.example/"), {
		name: "TypeError",
		message: /no server is registered for https:\/\/nobody.example/,
	});
	await assert.rejects(b.open("javascript:alert(1)"), { name: "TypeError", message: /only requests http and https/ });
	assert.equal(b.history.length, 0);
});

test("open is a typed navigation: Sec-Fetch-Site none, user activation, no Origin", async () => {
	const b = browser({ [APP]: async (r) => new Response(`hello ${r.method}`) });
	const page = await b.open(`${APP}/home`);
	assert.equal(page.url.href, `${APP}/home`);
	assert.equal(page.origin, APP);
	assert.equal(await page.response?.text(), "hello GET");
	const sent = last(b);
	assert.equal(sent.kind, "navigate");
	assert.equal(sent.initiator, undefined);
	assert.equal(sent.headers.get("sec-fetch-site"), "none");
	assert.equal(sent.headers.get("sec-fetch-mode"), "navigate");
	assert.equal(sent.headers.get("sec-fetch-dest"), "document");
	assert.equal(sent.headers.get("sec-fetch-user"), "?1");
	assert.equal(sent.headers.get("origin"), null);
	assert.equal(sent.status, 200);
});

test("http URLs get no Sec-Fetch-* headers (they are sent to secure URLs only)", async () => {
	const b = browser({ "http://app.example.com": ok });
	await b.open("http://app.example.com/");
	assert.equal(last(b).headers.get("sec-fetch-site"), null);
});

test("a typed navigation sends every cookie, even Strict ones", async () => {
	const b = browser({ [APP]: setCookies("s=1; SameSite=Strict; Secure; Path=/") });
	await b.open(APP);
	await b.open(APP);
	assert.equal(last(b).headers.get("cookie"), "s=1");
});

test("the history records each Set-Cookie outcome", async () => {
	const b = browser({ [APP]: setCookies("__Host-sid=1; Path=/", "ok=1") });
	await b.open(APP);
	assert.deepEqual(last(b).cookies.map(reason), ["host-prefix", "stored"]);
});

test("a link from another site is a cross-site top-level GET: Lax and Default sent, Strict not", async () => {
	const b = browser({ [APP]: setCookies("s=1; SameSite=Strict", "l=1; SameSite=Lax", "d=1") });
	await b.open(APP);
	const evil = b.pageAt(EVIL);
	await evil.navigate(`${APP}/account`);
	const sent = last(b);
	assert.equal(sent.headers.get("cookie"), "l=1; d=1");
	assert.equal(sent.headers.get("sec-fetch-site"), "cross-site");
	assert.equal(sent.headers.get("sec-fetch-user"), null);
	assert.equal(sent.initiator, EVIL);
});

test("userActivation adds Sec-Fetch-User", async () => {
	const b = browser({ [APP]: ok });
	await b.pageAt(EVIL).navigate(APP, { userActivation: true });
	assert.equal(last(b).headers.get("sec-fetch-user"), "?1");
});

test("a cross-site form POST carries Origin and only SameSite=None cookies", async () => {
	let body = "";
	const b = browser({
		[APP]: async (r) => {
			body = await r.text();
			return setCookies("s=1; SameSite=Strict", "l=1; SameSite=Lax", "d=1", "n=1; SameSite=None; Secure")(r);
		},
	});
	await b.open(APP);
	const page = await b.pageAt(`${EVIL}/win`).submit(`${APP}/transfer`, { to: "mallory", amount: "100" });
	const sent = last(b);
	assert.equal(sent.method, "POST");
	assert.equal(sent.headers.get("cookie"), "n=1");
	assert.equal(sent.headers.get("origin"), EVIL);
	assert.equal(sent.headers.get("content-type"), "application/x-www-form-urlencoded");
	assert.equal(sent.headers.get("sec-fetch-site"), "cross-site");
	assert.equal(sent.body, "to=mallory&amount=100");
	assert.equal(body, "to=mallory&amount=100");
	assert.equal(page.url.href, `${APP}/transfer`);
});

test("a form on a sibling subdomain is same-site: Strict cookies go along", async () => {
	const b = browser({ [APP]: setCookies("s=1; SameSite=Strict"), "https://blog.example.com": ok });
	await b.open(APP);
	await b.pageAt("https://blog.example.com/post").submit(`${APP}/x`, { a: "1" });
	const sent = last(b);
	assert.equal(sent.headers.get("cookie"), "s=1");
	assert.equal(sent.headers.get("sec-fetch-site"), "same-site");
	assert.equal(sent.headers.get("origin"), "https://blog.example.com");
});

test("a same-origin form POST is same-origin and sends Origin", async () => {
	const b = browser({ [APP]: ok });
	await b.pageAt(`${APP}/form`).submit("/save", { a: "1" });
	const sent = last(b);
	assert.equal(sent.url, `${APP}/save`);
	assert.equal(sent.headers.get("sec-fetch-site"), "same-origin");
	assert.equal(sent.headers.get("origin"), APP);
});

test("a GET form puts its fields in the query and has no body or Origin", async () => {
	const b = browser({ [APP]: ok });
	await b.pageAt(EVIL).submit(`${APP}/search?old=1`, { q: "auth" }, { method: "GET" });
	const sent = last(b);
	assert.equal(sent.url, `${APP}/search?q=auth`);
	assert.equal(sent.body, undefined);
	assert.equal(sent.headers.get("origin"), null);
});

function redirect(status: number, location: string, ...cookies: string[]): Handler {
	return async () => {
		const headers = new Headers({ location });
		for (const c of cookies) headers.append("set-cookie", c);
		return new Response(null, { status, headers });
	};
}

test("navigation follows every redirect status, resolving relative locations", async () => {
	for (const status of [301, 302, 303, 307, 308]) {
		const b = browser({
			[APP]: async (r) => (new URL(r.url).pathname === "/old" ? redirect(status, "/new")(r) : new Response("new")),
		});
		const page = await b.open(`${APP}/old`);
		assert.equal(page.url.href, `${APP}/new`, String(status));
		assert.equal(await page.response?.text(), "new");
		assert.deepEqual(
			b.history.map((h) => h.status),
			[status, 200],
		);
	}
});

test("a 3xx without Location, or a 300 or 304, ends the navigation", async () => {
	for (const handler of [async () => new Response(null, { status: 302 }), redirect(300, "/x"), redirect(304, "/x")]) {
		const b = browser({ [APP]: handler });
		const page = await b.open(APP);
		assert.equal(b.history.length, 1);
		assert.equal(page.url.href, `${APP}/`);
	}
});

test("301 and 302 turn POST into GET; 303 turns any method but HEAD into GET; 307 and 308 keep method and body", async () => {
	const expectations: [number, string, string | undefined][] = [
		[301, "GET", undefined],
		[302, "GET", undefined],
		[303, "GET", undefined],
		[307, "POST", "a=1"],
		[308, "POST", "a=1"],
	];
	for (const [status, method, body] of expectations) {
		const b = browser({ [APP]: async (r) => (new URL(r.url).pathname === "/post" ? redirect(status, "/done")(r) : new Response("done")) });
		await b.pageAt(APP).submit("/post", { a: "1" });
		const sent = last(b);
		assert.equal(sent.method, method, String(status));
		assert.equal(sent.body, body, String(status));
	}
});

test("manual redirect returns the redirect itself", async () => {
	const b = browser({ [APP]: redirect(302, `${EVIL}/steal`) });
	const page = await b.pageAt(APP).navigate(`${APP}/go`, { redirect: "manual" });
	assert.equal(page.response?.status, 302);
	assert.equal(page.response?.headers.get("location"), `${EVIL}/steal`);
	assert.equal(b.history.length, 1);
});

test("navigation follows maxRedirects redirects and fails on one more", async () => {
	const loop: Handler = async (r) => {
		const n = Number(new URL(r.url).searchParams.get("n"));
		return n === 0 ? new Response("end") : redirect(302, `/?n=${n - 1}`)(r);
	};
	const b = browser({ [APP]: loop });
	await b.open(`${APP}/?n=20`);
	assert.equal(b.history.length, 21);
	await assert.rejects(b.open(`${APP}/?n=21`), { name: "TypeError", message: /more than 20 redirects/ });
	const strict = browser({ [APP]: loop }, { maxRedirects: 0 });
	await strict.open(`${APP}/?n=0`);
	await assert.rejects(strict.open(`${APP}/?n=1`), /more than 0 redirects/);
});

test("an unparsable Location fails the navigation", async () => {
	const b = browser({ [APP]: redirect(302, "http://[") });
	await assert.rejects(b.open(APP), { name: "TypeError", message: /unparsable Location/ });
});

test("cookies set on a redirect hop are stored and sent on the next hop", async () => {
	const b = browser({
		[APP]: async (r) =>
			new URL(r.url).pathname === "/login" ? redirect(303, "/home", "sid=1; Secure; HttpOnly; Path=/")(r) : new Response("home"),
	});
	await b.open(`${APP}/login`);
	assert.equal(last(b).headers.get("cookie"), "sid=1");
});

test("a redirect chain that passes through another site is cross-site for Sec-Fetch-Site", async () => {
	const b = browser({
		[APP]: async (r) => (new URL(r.url).pathname === "/start" ? redirect(302, `${EVIL}/bounce`)(r) : new Response("x")),
		[EVIL]: redirect(302, `${APP}/end`),
	});
	await b.pageAt(APP).navigate("/start");
	assert.deepEqual(
		b.history.map((h) => h.headers.get("sec-fetch-site")),
		["same-origin", "cross-site", "cross-site"],
	);
});

test("a POST redirected across origins with 307 sends Origin: null (redirect-tainted origin)", async () => {
	const b = browser({
		[APP]: redirect(307, `${EVIL}/next`),
		[EVIL]: redirect(307, "https://third.example.org/end"),
		"https://third.example.org": ok,
	});
	await b.pageAt(APP).submit(`${APP}/form`, { a: "1" });
	assert.deepEqual(
		b.history.map((h) => h.headers.get("origin")),
		[APP, APP, "null"],
	);
});

// Browser.fetch

function cors(allowOrigin: string | undefined, extra: Record<string, string> = {}): Handler {
	return async (r) => {
		const headers = new Headers(extra);
		if (allowOrigin !== undefined) headers.set("access-control-allow-origin", allowOrigin);
		if (r.method === "OPTIONS") return new Response(null, { status: 204, headers });
		headers.set("content-type", "application/json");
		headers.set("x-secret", "s");
		return new Response('{"balance":100}', { headers });
	};
}

test("a same-origin fetch sends cookies, no Origin on GET, and returns the full response", async () => {
	const b = browser({ [APP]: setCookies("sid=1; Secure; HttpOnly; SameSite=Strict; Path=/") });
	await b.open(APP);
	const response = await b.pageAt(APP).fetch("/api");
	assert.equal(response.status, 200);
	const sent = last(b);
	assert.equal(sent.kind, "fetch");
	assert.equal(sent.headers.get("cookie"), "sid=1");
	assert.equal(sent.headers.get("origin"), null);
	assert.equal(sent.headers.get("sec-fetch-site"), "same-origin");
	assert.equal(sent.headers.get("sec-fetch-mode"), "cors");
	assert.equal(sent.headers.get("sec-fetch-dest"), "empty");
});

test("a same-origin POST fetch sends Origin; credentials omit sends no cookies", async () => {
	const b = browser({ [APP]: setCookies("sid=1; Secure; Path=/") });
	await b.open(APP);
	await b.pageAt(APP).fetch("/api", { method: "POST", body: "x", credentials: "omit" });
	const sent = last(b);
	assert.equal(sent.headers.get("origin"), APP);
	assert.equal(sent.headers.get("cookie"), null);
	assert.equal(sent.headers.get("content-type"), "text/plain;charset=UTF-8");
});

test("a cross-origin fetch with default credentials sends no cookies but does send Origin", async () => {
	const b = browser({ [APP]: cors("*") });
	b.jar.receive("n=1; SameSite=None; Secure", source(APP));
	await b.pageAt(EVIL).fetch(`${APP}/public`);
	assert.equal(last(b).headers.get("cookie"), null);
	assert.equal(last(b).headers.get("origin"), EVIL);
});

test("credentials include sends SameSite=None cookies cross-site and is readable with an exact origin plus Allow-Credentials", async () => {
	const b = browser({ [APP]: cors(EVIL, { "access-control-allow-credentials": "true" }) });
	b.jar.receive("n=1; SameSite=None; Secure", source(APP));
	b.jar.receive("l=1; SameSite=Lax", source(APP));
	const response = await b.pageAt(EVIL).fetch(`${APP}/balance`, { credentials: "include" });
	assert.equal(await response.text(), '{"balance":100}');
	assert.equal(last(b).headers.get("cookie"), "n=1");
	assert.equal(last(b).headers.get("sec-fetch-site"), "cross-site");
});

test("CORS check: the response is withheld unless Allow-Origin and Allow-Credentials fit the request", async () => {
	const cases: [string | undefined, Record<string, string>, "omit" | "include", boolean][] = [
		["*", {}, "omit", true],
		["*", { "access-control-allow-credentials": "true" }, "include", false],
		[EVIL, {}, "omit", true],
		[EVIL, {}, "include", false],
		[EVIL, { "access-control-allow-credentials": "TRUE" }, "include", false],
		[EVIL, { "access-control-allow-credentials": "true" }, "include", true],
		[`${EVIL}/`, {}, "omit", false],
		["https://EVIL.example", {}, "omit", false],
		[undefined, {}, "omit", false],
		["null", {}, "omit", false],
	];
	for (const [allow, extra, credentials, readable] of cases) {
		const b = browser({ [APP]: cors(allow, extra) });
		const attempt = b.pageAt(EVIL).fetch(`${APP}/data`, { credentials });
		const label = `${allow} ${JSON.stringify(extra)} ${credentials}`;
		if (readable) {
			assert.equal((await attempt).status, 200, label);
		} else {
			await assert.rejects(attempt, { name: "TypeError", message: /CORS check failed/ }, label);
		}
		assert.equal(b.history.length, 1, `${label}: the request reached the server either way`);
	}
});

test("a failed CORS check still stores the response's SameSite=None cookies", async () => {
	const b = browser({ [APP]: setCookies("n=1; SameSite=None; Secure", "l=1; SameSite=Lax; Secure") });
	await assert.rejects(b.pageAt(EVIL).fetch(APP, { credentials: "include" }), TypeError);
	assert.deepEqual(last(b).cookies.map(reason), ["stored", "samesite-cross-site"]);
	assert.deepEqual(
		b.jar.list().map((c) => c.name),
		["n"],
	);
});

test("a CORS response exposes only safelisted headers plus Access-Control-Expose-Headers, never Set-Cookie", async () => {
	const b = browser({ [APP]: cors("*", { "access-control-expose-headers": "X-Request-Id", "x-request-id": "7", "set-cookie": "a=1" }) });
	const response = await b.pageAt(EVIL).fetch(APP);
	assert.equal(response.headers.get("content-type"), "application/json");
	assert.equal(response.headers.get("x-request-id"), "7");
	assert.equal(response.headers.get("x-secret"), null);
	assert.equal(response.headers.get("set-cookie"), null);
	const star = browser({ [APP]: cors("*", { "access-control-expose-headers": "*" }) });
	assert.equal((await star.pageAt(EVIL).fetch(APP)).headers.get("x-secret"), "s");
	const credentialed = browser({ [APP]: cors(EVIL, { "access-control-expose-headers": "*", "access-control-allow-credentials": "true" }) });
	assert.equal((await credentialed.pageAt(EVIL).fetch(APP, { credentials: "include" })).headers.get("x-secret"), null);
});

test("a simple cross-origin request needs no preflight: GET, HEAD, or POST with a form or text/plain body", async () => {
	for (const init of [
		{},
		{ method: "HEAD" },
		{ method: "POST", body: '{"to":"mallory"}' },
		{ method: "POST", body: new URLSearchParams({ a: "1" }) },
		{ method: "POST", body: "x", headers: { "content-type": "multipart/form-data; boundary=x" } },
		{ headers: { accept: "application/json", "accept-language": "en-GB", "content-language": "en" } },
	]) {
		const b = browser({ [APP]: cors("*") });
		await b.pageAt(EVIL).fetch(APP, init);
		assert.deepEqual(
			b.history.map((h) => h.kind),
			["fetch"],
			JSON.stringify(init),
		);
	}
});

test("a non-simple request is preflighted with OPTIONS, without cookies, naming its method and unsafe headers", async () => {
	const b = browser({
		[APP]: cors(EVIL, {
			"access-control-allow-credentials": "true",
			"access-control-allow-methods": "PUT",
			"access-control-allow-headers": "content-type, x-csrf-token",
		}),
	});
	b.jar.receive("n=1; SameSite=None; Secure", source(APP));
	await b.pageAt(EVIL).fetch(APP, {
		method: "put",
		credentials: "include",
		headers: { "X-CSRF-Token": "t", "content-type": "application/json" },
		body: "{}",
	});
	const [preflight, actual] = b.history;
	assert.equal(preflight?.kind, "preflight");
	assert.equal(preflight?.method, "OPTIONS");
	assert.equal(preflight?.headers.get("cookie"), null);
	assert.equal(preflight?.headers.get("origin"), EVIL);
	assert.equal(preflight?.headers.get("access-control-request-method"), "PUT");
	assert.equal(preflight?.headers.get("access-control-request-headers"), "content-type,x-csrf-token");
	assert.equal(preflight?.headers.get("sec-fetch-mode"), "cors");
	assert.equal(actual?.method, "PUT");
	assert.equal(actual?.headers.get("cookie"), "n=1");
});

test("a refused preflight stops the request before it is sent", async () => {
	const cases: [Handler, RegExp][] = [
		[cors(undefined), /Access-Control-Allow-Origin null/],
		[async () => new Response(null, { status: 500, headers: { "access-control-allow-origin": "*" } }), /status is 500/],
		[cors("*"), /method PUT is not in Access-Control-Allow-Methods/],
		[cors("*", { "access-control-allow-methods": "put" }), /method PUT/],
		[cors("*", { "access-control-allow-methods": "PUT" }), /header x-csrf-token is not in Access-Control-Allow-Headers/],
	];
	for (const [handler, message] of cases) {
		const b = browser({ [APP]: handler });
		await assert.rejects(b.pageAt(EVIL).fetch(APP, { method: "PUT", headers: { "x-csrf-token": "t" } }), { name: "TypeError", message });
		assert.deepEqual(
			b.history.map((h) => h.kind),
			["preflight"],
			String(message),
		);
	}
});

test("* allows any method and header without credentials, and is a literal name with credentials", async () => {
	const star = { "access-control-allow-methods": "*", "access-control-allow-headers": "*" };
	const open = browser({ [APP]: cors("*", star) });
	await open.pageAt(EVIL).fetch(APP, { method: "DELETE", headers: { "x-anything": "1" } });
	assert.equal(last(open).method, "DELETE");
	const credentialed = browser({ [APP]: cors(EVIL, { ...star, "access-control-allow-credentials": "true" }) });
	await assert.rejects(credentialed.pageAt(EVIL).fetch(APP, { method: "DELETE", credentials: "include" }), /method DELETE/);
	const headersOnly = browser({ [APP]: cors(EVIL, { "access-control-allow-headers": "*", "access-control-allow-credentials": "true" }) });
	await assert.rejects(
		headersOnly.pageAt(EVIL).fetch(APP, { credentials: "include", headers: { "x-anything": "1" } }),
		/header x-anything/,
	);
});

test("Authorization must be named explicitly; * does not cover it", async () => {
	const b = browser({ [APP]: cors("*", { "access-control-allow-headers": "*" }) });
	await assert.rejects(b.pageAt(EVIL).fetch(APP, { headers: { authorization: "Bearer t" } }), /Authorization must be named/);
	const named = browser({ [APP]: cors("*", { "access-control-allow-headers": "Authorization" }) });
	await named.pageAt(EVIL).fetch(APP, { headers: { authorization: "Bearer t" } });
	assert.equal(last(named).headers.get("authorization"), "Bearer t");
});

test("scripts cannot set forbidden request headers: Cookie, Origin, Host, Sec-* and Proxy-* are dropped", async () => {
	const b = browser({ [APP]: ok });
	await b.pageAt(APP).fetch("/x", {
		headers: {
			cookie: "sid=forged",
			origin: "https://bank.example",
			"sec-fetch-site": "same-origin",
			"proxy-authorization": "x",
			host: "x",
			"x-ok": "1",
		},
	});
	const sent = last(b);
	assert.equal(sent.headers.get("cookie"), null);
	assert.equal(sent.headers.get("origin"), null);
	assert.equal(sent.headers.get("proxy-authorization"), null);
	assert.equal(sent.headers.get("x-ok"), "1");
});

test("no-cors reaches the server with cookies and returns an opaque response", async () => {
	const b = browser({ [APP]: async () => new Response("secret", { headers: { "x-secret": "s" } }) });
	b.jar.receive("n=1; SameSite=None; Secure", source(APP));
	b.jar.receive("l=1; SameSite=Lax", source(APP));
	const response = await b.pageAt(EVIL).fetch(`${APP}/delete?id=7`, { mode: "no-cors", credentials: "include", destination: "image" });
	assert.equal(response.status, 0);
	assert.equal(response.type, "error");
	const sent = last(b);
	assert.equal(sent.headers.get("cookie"), "n=1");
	assert.equal(sent.headers.get("sec-fetch-mode"), "no-cors");
	assert.equal(sent.headers.get("sec-fetch-dest"), "image");
	assert.equal(sent.headers.get("origin"), null);
});

test("no-cors allows only GET, HEAD and POST, and drops headers that are not safelisted", async () => {
	const b = browser({ [APP]: ok });
	await assert.rejects(b.pageAt(EVIL).fetch(APP, { mode: "no-cors", method: "PUT" }), /no-cors requests may only use GET, HEAD or POST/);
	await b
		.pageAt(EVIL)
		.fetch(APP, { mode: "no-cors", method: "POST", body: "{}", headers: { "content-type": "application/json", "x-csrf": "1" } });
	const sent = last(b);
	assert.equal(sent.headers.get("x-csrf"), null);
	assert.equal(sent.headers.get("content-type"), "text/plain;charset=UTF-8");
	assert.equal(sent.headers.get("origin"), EVIL);
});

test("mode same-origin refuses a cross-origin URL before sending", async () => {
	const b = browser({ [APP]: ok });
	await assert.rejects(b.pageAt(EVIL).fetch(APP, { mode: "same-origin" }), /same-origin fetch from https:\/\/evil.example cannot request/);
	assert.equal(b.history.length, 0);
});

test("a same-site fetch response may set a Lax cookie", async () => {
	const b = browser({
		[APP]: async () =>
			new Response("x", { headers: { "access-control-allow-origin": "https://blog.example.com", "set-cookie": "l=1; SameSite=Lax" } }),
	});
	await b
		.pageAt("https://blog.example.com")
		.fetch(APP, { credentials: "include" })
		.catch(() => undefined);
	assert.deepEqual(last(b).cookies.map(reason), ["stored"]);
});

test("a sandboxed page sends Origin: null, which a server can wrongly allow", async () => {
	const b = browser({ [APP]: cors("null", { "access-control-allow-credentials": "true" }) });
	b.jar.receive("n=1; SameSite=None; Secure", source(APP));
	const sandboxed = b.pageAt(`${EVIL}/frame`, { sandboxed: true });
	assert.equal(sandboxed.origin, "null");
	const response = await sandboxed.fetch(`${APP}/me`, { credentials: "include" });
	assert.equal(await response.text(), '{"balance":100}');
	const sent = last(b);
	assert.equal(sent.headers.get("origin"), "null");
	assert.equal(sent.headers.get("cookie"), "n=1");
	assert.equal(sent.headers.get("sec-fetch-site"), "cross-site");
});

test("a CORS fetch follows redirects, checks CORS on each hop, and sends Origin: null after a cross-origin hop", async () => {
	const b = browser({
		[APP]: redirect(302, "https://api.example.org/data"),
		"https://api.example.org": cors("null"),
	});
	const hop: Handler = async (r) => {
		const response = await redirect(302, "https://api.example.org/data")(r);
		response.headers.set("access-control-allow-origin", EVIL);
		return response;
	};
	const ok2 = browser({ [APP]: hop, "https://api.example.org": cors("null") });
	await ok2.pageAt(EVIL).fetch(APP);
	assert.deepEqual(
		ok2.history.map((h) => h.headers.get("origin")),
		[EVIL, "null"],
	);
	await assert.rejects(b.pageAt(EVIL).fetch(APP), /CORS check failed for https:\/\/app.example.com\//);
});

test("a same-origin fetch redirected cross-origin becomes a CORS request", async () => {
	const b = browser({ [APP]: redirect(302, `${EVIL}/x`), [EVIL]: cors(undefined) });
	await assert.rejects(b.pageAt(APP).fetch("/go"), /CORS check failed for https:\/\/evil.example\/x/);
	assert.equal(last(b).headers.get("origin"), APP);
	const strict = browser({ [APP]: redirect(302, `${EVIL}/x`), [EVIL]: ok });
	await assert.rejects(strict.pageAt(APP).fetch("/go", { mode: "same-origin" }), /cannot request https:\/\/evil.example\/x/);
});

test("a CORS redirect to a URL with credentials is refused", async () => {
	const hop: Handler = async () =>
		new Response(null, { status: 302, headers: { location: "https://user:pw@api.example.org/", "access-control-allow-origin": "*" } });
	const b = browser({ [APP]: hop });
	await assert.rejects(b.pageAt(EVIL).fetch(APP), /may not carry credentials/);
});

test("fetch redirects: 303 drops the body and Content-Type; the redirect limit applies", async () => {
	const b = browser({ [APP]: async (r) => (new URL(r.url).pathname === "/a" ? redirect(303, "/b")(r) : new Response("b")) });
	await b.pageAt(APP).fetch("/a", { method: "POST", body: "x" });
	const sent = last(b);
	assert.equal(sent.method, "GET");
	assert.equal(sent.body, undefined);
	assert.equal(sent.headers.get("content-type"), null);
	const looping = browser({ [APP]: redirect(302, "/") }, { maxRedirects: 3 });
	await assert.rejects(looping.pageAt(APP).fetch("/"), /more than 3 redirects/);
	assert.equal(looping.history.length, 4);
	const bad = browser({ [APP]: redirect(302, "http://[") });
	await assert.rejects(bad.pageAt(APP).fetch("/"), /unparsable Location/);
});

test("fetch normalizes standard method names and refuses a GET body", async () => {
	const b = browser({ [APP]: ok });
	await b.pageAt(APP).fetch("/", { method: "delete" });
	assert.equal(last(b).method, "DELETE");
	await b.pageAt(APP).fetch("/", { method: "patch" });
	assert.equal(last(b).method, "patch");
	await assert.rejects(b.pageAt(APP).fetch("/", { body: "x" }), TypeError);
});

// Page: document.cookie and localStorage

test("document.cookie shows non-HttpOnly cookies and setCookie reports the outcome", async () => {
	const b = browser({ [APP]: setCookies("sid=1; HttpOnly; Secure; Path=/", "theme=dark; Path=/") });
	await b.open(APP);
	const page = b.pageAt(`${APP}/settings`);
	assert.equal(page.cookie, "theme=dark");
	page.cookie = "lang=en; Path=/";
	assert.equal(page.cookie, "theme=dark; lang=en");
	assert.equal(reason(page.setCookie("sid=stolen; Path=/")), "overwrites-httponly");
	assert.equal(reason(page.setCookie("x=1; HttpOnly")), "httponly-from-script");
	assert.equal(last(b).headers.get("cookie"), null);
	await b.open(APP);
	assert.equal(last(b).headers.get("cookie"), "sid=1; theme=dark; lang=en");
});

test("document.cookie encodes and decodes UTF-8", () => {
	const b = browser();
	const page = b.pageAt(APP);
	page.cookie = "name=J\u00fcrgen";
	assert.equal(page.cookie, "name=J\u00fcrgen");
	assert.equal(b.jar.list()[0]?.value, "J\u00c3\u00bcrgen");
});

test("localStorage is one map per origin, shared by every page on it", () => {
	const b = browser();
	b.pageAt(`${APP}/login`).localStorage.set("access_token", "t");
	assert.equal(b.pageAt(`${APP}/profile`).localStorage.get("access_token"), "t");
	assert.equal(b.pageAt(EVIL).localStorage.get("access_token"), undefined);
	assert.equal(b.storage(APP).get("access_token"), "t");
});

test("a sandboxed page has no document.cookie or localStorage", () => {
	const page = browser().pageAt(APP, { sandboxed: true });
	assert.throws(() => page.cookie, { name: "SecurityError" });
	assert.throws(() => page.setCookie("a=1"), { name: "SecurityError" });
	assert.throws(() => page.localStorage, { name: "SecurityError" });
});

test("a navigated page keeps its URL, origin and response, and navigates relative to itself", async () => {
	const b = browser({ [APP]: async (r) => new Response(new URL(r.url).pathname) });
	const page = await b.open(`${APP}/a/b`);
	const next = await page.navigate("c");
	assert.equal(next.url.href, `${APP}/a/c`);
	assert.equal(await next.response?.text(), "/a/c");
	assert.equal(b.pageAt(APP).response, undefined);
});

// Fetch helpers

test("corsCheck follows Fetch section 4.10", () => {
	const h = (o: Record<string, string>): Headers => new Headers(o);
	assert.ok(corsCheck(EVIL, false, h({ "access-control-allow-origin": "*" })));
	assert.ok(!corsCheck(EVIL, true, h({ "access-control-allow-origin": "*", "access-control-allow-credentials": "true" })));
	assert.ok(corsCheck(EVIL, true, h({ "access-control-allow-origin": EVIL, "access-control-allow-credentials": "true" })));
	assert.ok(!corsCheck(EVIL, true, h({ "access-control-allow-origin": EVIL })));
	assert.ok(!corsCheck(EVIL, false, h({})));
	assert.ok(corsCheck("null", false, h({ "access-control-allow-origin": "null" })));
});

test("isSafelistedRequestHeader follows Fetch section 2.2.2", () => {
	assert.ok(isSafelistedRequestHeader("Accept", "application/json"));
	assert.ok(!isSafelistedRequestHeader("accept", "a(b)"));
	assert.ok(isSafelistedRequestHeader("accept-language", "en-GB,en;q=0.9"));
	assert.ok(!isSafelistedRequestHeader("accept-language", "en_GB"));
	assert.ok(isSafelistedRequestHeader("content-type", "text/plain;charset=UTF-8"));
	assert.ok(isSafelistedRequestHeader("content-type", "Application/X-WWW-Form-Urlencoded"));
	assert.ok(!isSafelistedRequestHeader("content-type", "application/json"));
	assert.ok(!isSafelistedRequestHeader("content-type", 'text/plain; x="y"'));
	assert.ok(!isSafelistedRequestHeader("accept", "a".repeat(129)));
	assert.ok(isSafelistedRequestHeader("accept", "a".repeat(128)));
	assert.ok(!isSafelistedRequestHeader("x-requested-with", "XMLHttpRequest"));
	assert.ok(!isSafelistedRequestHeader("range", "bytes=0-1"));
});

test("corsUnsafeHeaderNames lists unsafe names sorted and lower case; a repeated safelisted header joins past 128 bytes", () => {
	assert.deepEqual(corsUnsafeHeaderNames(new Headers({ "X-B": "1", "X-A": "1", accept: "*/*" })), ["x-a", "x-b"]);
	const repeated = new Headers({ accept: "a".repeat(128) });
	repeated.append("content-language", "c".repeat(100));
	repeated.append("content-language", "c".repeat(100));
	assert.deepEqual(corsUnsafeHeaderNames(repeated), ["content-language"]);
});
