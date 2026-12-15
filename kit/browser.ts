// An in-process user agent. Servers are plain request handlers registered
// per origin, and the browser applies the parts of the cookie and fetch
// rules that auth code depends on: the cookie jar of RFC 6265bis (draft
// -22), redirects, Origin and Sec-Fetch-* headers, and the CORS checks of
// the WHATWG Fetch standard. Nothing here talks to a network.
//
// Not modelled: frames, the preflight cache, Lax-allowing-unsafe, the
// full public suffix list (see BrowserOptions.publicSuffixes), cookie
// eviction by count, Referer, and opaque-redirect responses.

import type { Clock } from "./clock.ts";

export type Handler = (request: Request) => Promise<Response>;

export type SameSite = "Strict" | "Lax" | "None" | "Default";

export interface Cookie {
	readonly name: string;
	readonly value: string;
	/** The host (host-only cookies) or the Domain attribute, lower case without a leading dot. */
	readonly domain: string;
	readonly path: string;
	readonly hostOnly: boolean;
	readonly secure: boolean;
	readonly httpOnly: boolean;
	readonly sameSite: SameSite;
	readonly persistent: boolean;
	/** Milliseconds since the epoch. Infinity for a session cookie. */
	readonly expires: number;
	readonly created: number;
}

/** Why the jar ignored a cookie. Each value names the RFC 6265bis section 5.6 or 5.7 step that refused it. */
export type CookieRefusal =
	| "malformed"
	| "empty"
	| "domain-not-ascii"
	| "public-suffix"
	| "domain-mismatch"
	| "secure-from-insecure"
	| "httponly-from-script"
	| "overlays-secure"
	| "samesite-cross-site"
	| "samesite-none-insecure"
	| "secure-prefix"
	| "host-prefix"
	| "prefix-in-value"
	| "overwrites-httponly";

export type CookieOutcome =
	| { readonly outcome: "stored"; readonly cookie: Cookie }
	| { readonly outcome: "removed"; readonly cookie: Cookie }
	| { readonly outcome: "ignored"; readonly reason: CookieRefusal; readonly header: string };

export interface ParsedSetCookie {
	readonly name: string;
	readonly value: string;
	readonly attributes: readonly { readonly name: string; readonly value: string }[];
}

/** Where a cookie arrives from: an HTTP response, or a script writing document.cookie. */
export interface CookieSource {
	readonly url: URL;
	readonly api: "http" | "script";
	/** RFC 6265bis section 5.2: the request was same-site with the page that made it. */
	readonly sameSite: boolean;
	readonly topLevelNavigation: boolean;
}

export interface CookieRetrieval extends CookieSource {
	readonly method: string;
}

const DAY = 86_400_000;
// RFC 6265bis section 5.5: Expires and Max-Age are capped at 400 days.
const COOKIE_AGE_LIMIT = 400 * DAY;
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS", "TRACE"]);

function isCtl(code: number): boolean {
	return (code <= 0x08 || (code >= 0x0a && code <= 0x1f) || code === 0x7f) && code !== 0x09;
}

function trimWsp(s: string): string {
	return s.replace(/^[ \t]+|[ \t]+$/g, "");
}

/**
 * RFC 6265bis section 5.6. The input is a header value as Headers returns
 * it: one character per octet. Returns undefined when the whole
 * set-cookie-string is ignored.
 */
export function parseSetCookie(input: string): ParsedSetCookie | undefined {
	for (let i = 0; i < input.length; i++) {
		const code = input.charCodeAt(i);
		if (isCtl(code) || code > 0xff) {
			return undefined;
		}
	}
	const semicolon = input.indexOf(";");
	const pair = semicolon === -1 ? input : input.slice(0, semicolon);
	let unparsed = semicolon === -1 ? "" : input.slice(semicolon);
	const equals = pair.indexOf("=");
	const name = equals === -1 ? "" : trimWsp(pair.slice(0, equals));
	const value = trimWsp(equals === -1 ? pair : pair.slice(equals + 1));
	if (name.length + value.length > 4096) {
		return undefined;
	}
	const attributes: { name: string; value: string }[] = [];
	while (unparsed !== "") {
		unparsed = unparsed.slice(1);
		const next = unparsed.indexOf(";");
		const av = next === -1 ? unparsed : unparsed.slice(0, next);
		unparsed = next === -1 ? "" : unparsed.slice(next);
		const eq = av.indexOf("=");
		const attributeValue = trimWsp(eq === -1 ? "" : av.slice(eq + 1));
		if (attributeValue.length > 1024) {
			continue;
		}
		attributes.push({ name: trimWsp(eq === -1 ? av : av.slice(0, eq)), value: attributeValue });
	}
	return { name, value, attributes };
}

const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

function isDelimiter(code: number): boolean {
	return (
		code === 0x09 ||
		(code >= 0x20 && code <= 0x2f) ||
		(code >= 0x3b && code <= 0x40) ||
		(code >= 0x5b && code <= 0x60) ||
		(code >= 0x7b && code <= 0x7e)
	);
}

/** RFC 6265bis section 5.1.1. Returns milliseconds since the epoch, or undefined when the date does not parse. */
export function parseCookieDate(input: string): number | undefined {
	const tokens: string[] = [];
	let token = "";
	for (const ch of input) {
		if (isDelimiter(ch.charCodeAt(0))) {
			if (token !== "") tokens.push(token);
			token = "";
		} else {
			token += ch;
		}
	}
	if (token !== "") tokens.push(token);

	let time: [number, number, number] | undefined;
	let day: number | undefined;
	let month: number | undefined;
	let year: number | undefined;
	for (const t of tokens) {
		const hms = time === undefined ? /^(\d{1,2}):(\d{1,2}):(\d{1,2})(?:\D|$)/.exec(t) : null;
		if (hms !== null) {
			time = [Number(hms[1]), Number(hms[2]), Number(hms[3])];
			continue;
		}
		const dom = day === undefined ? /^(\d{1,2})(?:\D|$)/.exec(t) : null;
		if (dom !== null) {
			day = Number(dom[1]);
			continue;
		}
		const mon = month === undefined ? MONTHS.indexOf(t.slice(0, 3).toLowerCase()) : -1;
		if (mon !== -1 && t.length >= 3) {
			month = mon;
			continue;
		}
		const y = year === undefined ? /^(\d{2,4})(?:\D|$)/.exec(t) : null;
		if (y !== null) {
			year = Number(y[1]);
		}
	}
	if (time === undefined || day === undefined || month === undefined || year === undefined) {
		return undefined;
	}
	if (year >= 70 && year <= 99) year += 1900;
	else if (year >= 0 && year <= 69) year += 2000;
	const [hour, minute, second] = time;
	if (day < 1 || day > 31 || year < 1601 || hour > 23 || minute > 59 || second > 59) {
		return undefined;
	}
	const ms = Date.UTC(year, month, day, hour, minute, second);
	// Date.UTC rolls 31 February over into March; the cookie date does not exist.
	if (new Date(ms).getUTCDate() !== day) {
		return undefined;
	}
	return ms;
}

function isIpAddress(host: string): boolean {
	return host.startsWith("[") || /^\d+\.\d+\.\d+\.\d+$/.test(host);
}

/** RFC 6265bis section 5.1.3. Both inputs are canonical (lower case) host names. */
export function domainMatches(host: string, domain: string): boolean {
	if (host === domain) {
		return true;
	}
	return domain !== "" && host.endsWith(`.${domain}`) && !isIpAddress(host);
}

/** RFC 6265bis section 5.1.4. */
export function defaultPath(url: URL): string {
	const path = url.pathname;
	if (!path.startsWith("/") || path.lastIndexOf("/") === 0) {
		return "/";
	}
	return path.slice(0, path.lastIndexOf("/"));
}

/** RFC 6265bis section 5.1.4. "/admin" does not match "/administrator". */
export function pathMatches(requestPath: string, cookiePath: string): boolean {
	if (requestPath === cookiePath) {
		return true;
	}
	if (!requestPath.startsWith(cookiePath)) {
		return false;
	}
	return cookiePath.endsWith("/") || requestPath[cookiePath.length] === "/";
}

/** A secure context in the sense of RFC 6265bis section 5.8.3: https, or a loopback host. */
export function isSecureUrl(url: URL): boolean {
	const host = url.hostname;
	return (
		url.protocol === "https:" ||
		host === "localhost" ||
		host.endsWith(".localhost") ||
		host === "[::1]" ||
		/^127\.\d+\.\d+\.\d+$/.test(host)
	);
}

/**
 * Sites, after the HTML standard: same scheme, and the same registrable
 * domain (or the same host when there is none). Every single label is a
 * public suffix, as under the public suffix list's default "*" rule;
 * multi-label suffixes such as "github.io" are added per browser.
 */
export class Sites {
	readonly #suffixes: ReadonlySet<string>;

	constructor(publicSuffixes: readonly string[] = []) {
		this.#suffixes = new Set(publicSuffixes.map((s) => s.toLowerCase()));
	}

	isPublicSuffix(domain: string): boolean {
		return domain !== "" && !isIpAddress(domain) && (!domain.includes(".") || this.#suffixes.has(domain));
	}

	/** The registrable domain of host, or undefined for an IP address or a public suffix. */
	registrableDomain(host: string): string | undefined {
		if (host === "" || isIpAddress(host) || this.isPublicSuffix(host)) {
			return undefined;
		}
		const labels = host.split(".");
		// The last label is always a public suffix, so this stops.
		let i = 1;
		while (!this.isPublicSuffix(labels.slice(i).join("."))) i++;
		return labels.slice(i - 1).join(".");
	}

	/** Same site per HTML: schemes equal, and hosts equal or with the same registrable domain. "null" is never same site. */
	sameSite(origin: string, url: URL): boolean {
		if (origin === "null") {
			return false;
		}
		const a = new URL(origin);
		if (a.protocol !== url.protocol) {
			return false;
		}
		if (a.hostname === url.hostname) {
			return true;
		}
		const domain = this.registrableDomain(a.hostname);
		return domain !== undefined && domain === this.registrableDomain(url.hostname);
	}
}

interface StoredCookie extends Cookie {
	readonly order: number;
}

/** The cookie store of RFC 6265bis sections 5.7 and 5.8, on a virtual clock. */
export class CookieJar {
	readonly #clock: Pick<Clock, "now">;
	readonly #sites: Sites;
	#cookies: StoredCookie[] = [];
	#order = 0;

	constructor(clock: Pick<Clock, "now">, sites: Sites = new Sites()) {
		this.#clock = clock;
		this.#sites = sites;
	}

	/** Every live cookie, in insertion order. */
	list(): readonly Cookie[] {
		this.#evict();
		return this.#cookies.map(({ order: _order, ...cookie }) => cookie);
	}

	/** Receives one Set-Cookie header value (or a document.cookie assignment) and reports what the jar did with it. */
	receive(header: string, source: CookieSource): CookieOutcome {
		const ignore = (reason: CookieRefusal): CookieOutcome => ({ outcome: "ignored", reason, header });
		const parsed = parseSetCookie(header);
		if (parsed === undefined) {
			return ignore("malformed");
		}
		const { name, value, attributes } = parsed;
		if (name === "" && value === "") {
			return ignore("empty");
		}
		const now = this.#clock.now();
		const host = source.url.hostname;
		const secureUrl = isSecureUrl(source.url);

		let expires = Number.POSITIVE_INFINITY;
		let maxAgeSeen = false;
		let domainAttribute: string | undefined;
		let path: string | undefined;
		let secure = false;
		let httpOnly = false;
		let sameSiteSeen = false;
		let lastSameSite: SameSite = "Default";
		for (const attribute of attributes) {
			const key = attribute.name.toLowerCase();
			const v = attribute.value;
			if (key === "expires" && !maxAgeSeen) {
				const date = parseCookieDate(v);
				if (date !== undefined) {
					expires = Math.min(date, now + COOKIE_AGE_LIMIT);
				}
			} else if (key === "max-age") {
				if (/^-?\d+$/.test(v)) {
					const seconds = Number(v);
					maxAgeSeen = true;
					expires = seconds <= 0 ? Number.NEGATIVE_INFINITY : now + Math.min(seconds * 1000, COOKIE_AGE_LIMIT);
				}
			} else if (key === "domain") {
				domainAttribute = (v.startsWith(".") ? v.slice(1) : v).toLowerCase();
			} else if (key === "path") {
				path = v.startsWith("/") ? v : defaultPath(source.url);
			} else if (key === "secure") {
				secure = true;
			} else if (key === "httponly") {
				httpOnly = true;
			} else if (key === "samesite") {
				const lower = v.toLowerCase();
				lastSameSite = lower === "strict" ? "Strict" : lower === "lax" ? "Lax" : lower === "none" ? "None" : "Default";
				sameSiteSeen ||= lastSameSite !== "Default";
			}
		}
		const persistent = maxAgeSeen || expires !== Number.POSITIVE_INFINITY;

		let domain = domainAttribute ?? "";
		if ([...domain].some((ch) => ch.charCodeAt(0) > 0x7f || ch.charCodeAt(0) === 0)) {
			return ignore("domain-not-ascii");
		}
		if (this.#sites.isPublicSuffix(domain)) {
			// Section 5.7 step 9: Domain=example from attacker.example would reach every site under the suffix.
			if (domain !== host) {
				return ignore("public-suffix");
			}
			domain = "";
		}
		let hostOnly = true;
		if (domain !== "") {
			if (!domainMatches(host, domain)) {
				return ignore("domain-mismatch");
			}
			hostOnly = false;
		} else {
			domain = host;
		}
		const cookiePath = path ?? defaultPath(source.url);
		if (secure && !secureUrl) {
			return ignore("secure-from-insecure");
		}
		if (httpOnly && source.api === "script") {
			return ignore("httponly-from-script");
		}
		if (!secure && !secureUrl) {
			this.#evict();
			const overlays = this.#cookies.some(
				(old) =>
					old.name === name &&
					old.secure &&
					(domainMatches(old.domain, domain) || domainMatches(domain, old.domain)) &&
					pathMatches(cookiePath, old.path),
			);
			if (overlays) {
				return ignore("overlays-secure");
			}
		}
		const sameSite: SameSite = sameSiteSeen ? lastSameSite : "Default";
		if (sameSite !== "None" && !source.sameSite && !source.topLevelNavigation) {
			// Section 5.7 step 18: a cross-site subresource cannot set a Lax or Strict cookie.
			return ignore("samesite-cross-site");
		}
		if (sameSite === "None" && !secure) {
			return ignore("samesite-none-insecure");
		}
		const lowerName = name.toLowerCase();
		if (lowerName.startsWith("__secure-") && !secure) {
			return ignore("secure-prefix");
		}
		if (lowerName.startsWith("__host-") && !(secure && hostOnly && path !== undefined && cookiePath === "/")) {
			return ignore("host-prefix");
		}
		const lowerValue = value.toLowerCase();
		if (name === "" && (lowerValue.startsWith("__secure-") || lowerValue.startsWith("__host-"))) {
			return ignore("prefix-in-value");
		}

		let created = now;
		let order = this.#order++;
		const index = this.#cookies.findIndex(
			(old) => old.name === name && old.domain === domain && old.hostOnly === hostOnly && old.path === cookiePath,
		);
		const old = this.#cookies[index];
		if (old !== undefined) {
			if (source.api === "script" && old.httpOnly) {
				return ignore("overwrites-httponly");
			}
			created = old.created;
			order = old.order;
			this.#cookies.splice(index, 1);
		}
		const cookie: StoredCookie = {
			name,
			value,
			domain,
			path: cookiePath,
			hostOnly,
			secure,
			httpOnly,
			sameSite,
			persistent,
			expires,
			created,
			order,
		};
		const { order: _order, ...visible } = cookie;
		if (expires <= now) {
			return { outcome: "removed", cookie: visible };
		}
		this.#cookies.push(cookie);
		return { outcome: "stored", cookie: visible };
	}

	/** RFC 6265bis section 5.8.3: the cookie-string for a request or for document.cookie. Empty when nothing matches. */
	retrieve(retrieval: CookieRetrieval): string {
		this.#evict();
		const host = retrieval.url.hostname;
		const secureUrl = isSecureUrl(retrieval.url);
		const matching = this.#cookies.filter((cookie) => {
			const hostMatch = cookie.hostOnly ? host === cookie.domain : domainMatches(host, cookie.domain);
			if (!hostMatch || !pathMatches(retrieval.url.pathname, cookie.path)) {
				return false;
			}
			if (cookie.secure && !secureUrl) {
				return false;
			}
			if (cookie.httpOnly && retrieval.api === "script") {
				return false;
			}
			if (cookie.sameSite !== "None" && !retrieval.sameSite) {
				// Lax (and Default, which is Lax) survives only a cross-site top-level navigation with a safe method.
				return (
					retrieval.api === "http" &&
					(cookie.sameSite === "Lax" || cookie.sameSite === "Default") &&
					SAFE_METHODS.has(retrieval.method) &&
					retrieval.topLevelNavigation
				);
			}
			return true;
		});
		matching.sort((a, b) => b.path.length - a.path.length || a.created - b.created || a.order - b.order);
		return matching.map((c) => (c.name === "" ? c.value : `${c.name}=${c.value}`)).join("; ");
	}

	#evict(): void {
		const now = this.#clock.now();
		// A cookie is gone at its expiry instant: Max-Age=60 set at t is absent at t + 60 s.
		this.#cookies = this.#cookies.filter((c) => c.expires > now);
	}
}

export interface BrowserOptions {
	readonly clock: Pick<Clock, "now">;
	/** Redirects followed before a navigation or fetch fails. Fetch section 4.4 uses 20. */
	readonly maxRedirects?: number;
	/** Multi-label public suffixes, such as "github.io". Every single label is already one. */
	readonly publicSuffixes?: readonly string[];
}

export interface SentRequest {
	readonly kind: "navigate" | "fetch" | "preflight";
	readonly method: string;
	readonly url: string;
	/** The request headers as the server received them. */
	readonly headers: Headers;
	readonly body: string | undefined;
	/** The origin of the page that made the request; undefined when the user typed the URL. */
	readonly initiator: string | undefined;
	readonly status: number;
	readonly responseHeaders: Headers;
	/** What the jar did with each Set-Cookie in the response. Empty when credentials were not included. */
	readonly cookies: readonly CookieOutcome[];
}

export interface NavigateInit {
	readonly method?: "GET" | "POST";
	readonly body?: URLSearchParams;
	/** "manual" stops at the first redirect and returns it as the page's response. */
	readonly redirect?: "follow" | "manual";
	/** The navigation follows a click by the user (sends Sec-Fetch-User). An auto-submitted form has none. */
	readonly userActivation?: boolean;
}

export interface FetchInit {
	readonly method?: string;
	readonly headers?: ConstructorParameters<typeof Headers>[0];
	readonly body?: string | URLSearchParams;
	readonly mode?: "cors" | "no-cors" | "same-origin";
	readonly credentials?: "omit" | "same-origin" | "include";
	/** Sec-Fetch-Dest; "image" or "script" model the requests of an <img> or <script> tag. */
	readonly destination?: "empty" | "image" | "script" | "style";
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const SAFELISTED_METHODS = new Set(["GET", "HEAD", "POST"]);
const NORMALIZED_METHODS = new Set(["DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"]);
const FORBIDDEN_HEADERS = new Set([
	"accept-charset",
	"accept-encoding",
	"access-control-request-headers",
	"access-control-request-method",
	"connection",
	"content-length",
	"cookie",
	"cookie2",
	"date",
	"dnt",
	"expect",
	"host",
	"keep-alive",
	"origin",
	"referer",
	"set-cookie",
	"te",
	"trailer",
	"transfer-encoding",
	"upgrade",
	"via",
]);
const SAFELISTED_RESPONSE_HEADERS = new Set([
	"cache-control",
	"content-language",
	"content-length",
	"content-type",
	"expires",
	"last-modified",
	"pragma",
]);

function isForbiddenHeader(name: string): boolean {
	const lower = name.toLowerCase();
	return FORBIDDEN_HEADERS.has(lower) || lower.startsWith("proxy-") || lower.startsWith("sec-");
}

function hasUnsafeByte(value: string): boolean {
	return [...value].some((ch) => {
		const code = ch.charCodeAt(0);
		return (code < 0x20 && code !== 0x09) || '"():<>?@[\\]{}\x7f'.includes(ch);
	});
}

/** Fetch section 2.2.2: a CORS-safelisted request-header. */
export function isSafelistedRequestHeader(name: string, value: string): boolean {
	if (value.length > 128) {
		return false;
	}
	switch (name.toLowerCase()) {
		case "accept":
			return !hasUnsafeByte(value);
		case "accept-language":
		case "content-language":
			return /^[0-9A-Za-z *,\-.;=]*$/.test(value);
		case "content-type": {
			if (hasUnsafeByte(value)) {
				return false;
			}
			const essence = value.split(";")[0]?.trim().toLowerCase();
			return essence === "application/x-www-form-urlencoded" || essence === "multipart/form-data" || essence === "text/plain";
		}
		default:
			return false;
	}
}

/**
 * Fetch section 2.2.2: the sorted, lower-case names of headers that make a
 * request need a preflight. Headers joins repeated names into one value, so
 * the spec's 1024-byte total for safelisted values never comes into play:
 * the joined value already fails the 128-byte limit.
 */
export function corsUnsafeHeaderNames(headers: Headers): string[] {
	const unsafe: string[] = [];
	for (const [name, value] of headers) {
		if (!isSafelistedRequestHeader(name, value)) unsafe.push(name);
	}
	return unsafe.sort();
}

function headerList(value: string | null): string[] {
	return value === null
		? []
		: value
				.split(",")
				.map((s) => s.trim())
				.filter((s) => s !== "");
}

/**
 * Fetch section 4.10, the CORS check. The allowed origin must equal the
 * request's serialized origin byte for byte, and with credentials neither
 * "*" nor a missing Access-Control-Allow-Credentials: true is enough.
 */
export function corsCheck(serializedOrigin: string, credentials: boolean, response: Headers): boolean {
	const allowOrigin = response.get("access-control-allow-origin");
	if (allowOrigin === null) {
		return false;
	}
	if (!credentials && allowOrigin === "*") {
		return true;
	}
	if (allowOrigin !== serializedOrigin) {
		return false;
	}
	return !credentials || response.get("access-control-allow-credentials") === "true";
}

function redirectedMethod(status: number, method: string): string {
	if (((status === 301 || status === 302) && method === "POST") || (status === 303 && method !== "GET" && method !== "HEAD")) {
		return "GET";
	}
	return method;
}

function bodyText(body: string | URLSearchParams | undefined): string | undefined {
	return body === undefined ? undefined : body.toString();
}

/** Fetch's redirect-tainted origin: a hop left an origin that is neither the initiator's nor the next one's. */
function redirectTainted(initiator: string, urls: readonly URL[]): boolean {
	for (let i = 1; i < urls.length; i++) {
		const previous = urls[i - 1]!.origin;
		if (urls[i]!.origin !== previous && initiator !== previous) {
			return true;
		}
	}
	return false;
}

/** A user agent with a cookie jar, a set of in-process servers, and a log of every request it sent. */
export class Browser {
	readonly jar: CookieJar;
	readonly sites: Sites;
	readonly #servers = new Map<string, Handler>();
	readonly #history: SentRequest[] = [];
	readonly #storage = new Map<string, Map<string, string>>();
	readonly #maxRedirects: number;

	constructor(options: BrowserOptions) {
		const maxRedirects = options.maxRedirects ?? 20;
		if (!Number.isSafeInteger(maxRedirects) || maxRedirects < 0) {
			throw new RangeError(`maxRedirects must be a whole number from 0, got ${maxRedirects}`);
		}
		this.#maxRedirects = maxRedirects;
		this.sites = new Sites(options.publicSuffixes);
		this.jar = new CookieJar(options.clock, this.sites);
	}

	/** Every request sent so far, preflights included, oldest first. */
	get history(): readonly SentRequest[] {
		return this.#history;
	}

	/** Registers the server for one origin, such as "https://app.example.com". */
	serve(origin: string, handler: Handler): void {
		const parsed = URL.canParse(origin) ? new URL(origin) : undefined;
		if (parsed === undefined || parsed.origin !== origin || (parsed.protocol !== "https:" && parsed.protocol !== "http:")) {
			throw new TypeError(`serve needs an http or https origin with no path, such as "https://app.example.com", got "${origin}"`);
		}
		if (this.#servers.has(origin)) {
			throw new Error(`a server is already registered for ${origin}`);
		}
		this.#servers.set(origin, handler);
	}

	/** Opens url as if typed into the address bar: a top-level GET with no initiator. */
	open(url: string | URL): Promise<Page> {
		return this.#navigate(undefined, new URL(url), {});
	}

	/** A page already showing url, without requesting it: the attacker's page, or a page an XSS runs in. */
	pageAt(url: string | URL, options: { readonly sandboxed?: boolean } = {}): Page {
		const parsed = new URL(url);
		return new Page(this, parsed, options.sandboxed === true ? "null" : parsed.origin, undefined);
	}

	/** The localStorage of one origin. Any script running on that origin reads all of it. */
	storage(origin: string): Map<string, string> {
		let map = this.#storage.get(origin);
		if (map === undefined) {
			map = new Map();
			this.#storage.set(origin, map);
		}
		return map;
	}

	/** @internal Page.navigate and Page.submit. */
	navigateFrom(page: Page, url: URL, init: NavigateInit): Promise<Page> {
		return this.#navigate(page, url, init);
	}

	async #send(
		kind: SentRequest["kind"],
		initiator: string | undefined,
		url: URL,
		method: string,
		headers: Headers,
		body: string | undefined,
	): Promise<{ response: Response; record: SentRequest }> {
		if (url.protocol !== "https:" && url.protocol !== "http:") {
			throw new TypeError(`the browser only requests http and https URLs, got ${url.href}`);
		}
		const handler = this.#servers.get(url.origin);
		if (handler === undefined) {
			throw new TypeError(`no server is registered for ${url.origin} (requested ${url.href})`);
		}
		const request = new Request(url, { method, headers, body });
		const response = await handler(request);
		const record: SentRequest = {
			kind,
			method,
			url: url.href,
			headers: new Headers(headers),
			body,
			initiator,
			status: response.status,
			responseHeaders: new Headers(response.headers),
			cookies: [],
		};
		this.#history.push(record);
		return { response, record };
	}

	#storeCookies(record: SentRequest, response: Response, source: CookieSource): SentRequest {
		const cookies = response.headers.getSetCookie().map((header) => this.jar.receive(header, source));
		const updated = { ...record, cookies };
		this.#history[this.#history.lastIndexOf(record)] = updated;
		return updated;
	}

	#fetchSite(initiator: string | undefined, urls: readonly URL[]): string {
		// Fetch Metadata section 2.3: the least-trusted relation across the whole redirect chain.
		if (initiator === undefined) {
			return "none";
		}
		let site = "same-origin";
		for (const url of urls) {
			if (url.origin === initiator) continue;
			site = "cross-site";
			if (!this.sites.sameSite(initiator, url)) break;
			site = "same-site";
		}
		return site;
	}

	async #navigate(page: Page | undefined, start: URL, init: NavigateInit): Promise<Page> {
		const initiator = page?.origin;
		let method: string = init.method ?? "GET";
		let body = bodyText(init.body);
		const urls: URL[] = [];
		let current = start;
		for (;;) {
			urls.push(current);
			// RFC 6265bis section 5.2: a typed navigation has no client, so it is same-site.
			const sameSite = initiator === undefined || this.sites.sameSite(initiator, current);
			const headers = new Headers();
			const cookie = this.jar.retrieve({ url: current, api: "http", sameSite, method, topLevelNavigation: true });
			if (cookie !== "") headers.set("cookie", cookie);
			if (initiator !== undefined && method !== "GET" && method !== "HEAD") {
				headers.set("origin", redirectTainted(initiator, urls) ? "null" : initiator);
			}
			if (body !== undefined) headers.set("content-type", "application/x-www-form-urlencoded");
			if (isSecureUrl(current)) {
				headers.set("sec-fetch-site", this.#fetchSite(initiator, urls));
				headers.set("sec-fetch-mode", "navigate");
				headers.set("sec-fetch-dest", "document");
				if (initiator === undefined || init.userActivation === true) headers.set("sec-fetch-user", "?1");
			}
			const { response, record } = await this.#send("navigate", initiator, current, method, headers, body);
			// Section 5.7 step 18.3: a top-level navigation may set cookies of any SameSite value.
			this.#storeCookies(record, response, { url: current, api: "http", sameSite, topLevelNavigation: true });
			const location = response.headers.get("location");
			if (!REDIRECT_STATUSES.has(response.status) || location === null || init.redirect === "manual") {
				return new Page(this, current, current.origin, response);
			}
			if (urls.length > this.#maxRedirects) {
				throw new TypeError(`more than ${this.#maxRedirects} redirects, starting at ${start.href}`);
			}
			if (!URL.canParse(location, current)) {
				throw new TypeError(`the redirect from ${current.href} has an unparsable Location: ${location}`);
			}
			const nextMethod = redirectedMethod(response.status, method);
			if (nextMethod !== method) body = undefined;
			method = nextMethod;
			current = new URL(location, current);
		}
	}

	/** @internal Page.fetch. */
	async fetchFrom(page: Page, start: URL, init: FetchInit): Promise<Response> {
		const origin = page.origin;
		const mode = init.mode ?? "cors";
		const credentials = init.credentials ?? "same-origin";
		let method = init.method ?? "GET";
		if (NORMALIZED_METHODS.has(method.toUpperCase())) method = method.toUpperCase();
		if (mode === "no-cors" && !SAFELISTED_METHODS.has(method)) {
			throw new TypeError(`no-cors requests may only use GET, HEAD or POST, got ${method}`);
		}
		let body = bodyText(init.body);
		const requestHeaders = new Headers();
		// Scripts cannot set Cookie, Origin or Sec-* headers (Fetch section 2.2.2, forbidden request-header).
		for (const [name, value] of new Headers(init.headers)) {
			if (isForbiddenHeader(name)) continue;
			if (mode === "no-cors" && !isSafelistedRequestHeader(name, value)) continue;
			requestHeaders.append(name, value);
		}
		if (body !== undefined && !requestHeaders.has("content-type")) {
			requestHeaders.set(
				"content-type",
				init.body instanceof URLSearchParams ? "application/x-www-form-urlencoded;charset=UTF-8" : "text/plain;charset=UTF-8",
			);
		}

		const urls: URL[] = [];
		let current = start;
		let tainting: "basic" | "cors" | "opaque" = "basic";
		for (;;) {
			urls.push(current);
			if (tainting === "basic" && current.origin !== origin) {
				if (mode === "same-origin") {
					throw new TypeError(`a same-origin fetch from ${origin} cannot request ${current.href}`);
				}
				tainting = mode === "no-cors" ? "opaque" : "cors";
			}
			const serializedOrigin = redirectTainted(origin, urls) ? "null" : origin;
			const includeCredentials = credentials === "include" || (credentials === "same-origin" && tainting === "basic");
			const site = this.#fetchSite(origin, urls);
			const metadata = (headers: Headers): void => {
				if (!isSecureUrl(current)) return;
				headers.set("sec-fetch-site", site);
				headers.set("sec-fetch-mode", mode);
				headers.set("sec-fetch-dest", init.destination ?? "empty");
			};

			const unsafeNames = corsUnsafeHeaderNames(requestHeaders);
			if (tainting === "cors" && (!SAFELISTED_METHODS.has(method) || unsafeNames.length > 0)) {
				const preflight = new Headers({ accept: "*/*", "access-control-request-method": method, origin: serializedOrigin });
				if (unsafeNames.length > 0) preflight.set("access-control-request-headers", unsafeNames.join(","));
				metadata(preflight);
				// Fetch section 4.8: the preflight never carries cookies.
				const { response } = await this.#send("preflight", origin, current, "OPTIONS", preflight, undefined);
				const refusal = this.#preflightRefusal(response, serializedOrigin, credentials === "include", method, unsafeNames, requestHeaders);
				if (refusal !== undefined) {
					throw new TypeError(`CORS preflight to ${current.href} from ${serializedOrigin} failed: ${refusal}`);
				}
			}

			const headers = new Headers(requestHeaders);
			const sameSite = this.sites.sameSite(origin, current);
			if (includeCredentials) {
				const cookie = this.jar.retrieve({ url: current, api: "http", sameSite, method, topLevelNavigation: false });
				if (cookie !== "") headers.set("cookie", cookie);
			}
			if (tainting === "cors" || (method !== "GET" && method !== "HEAD")) {
				headers.set("origin", serializedOrigin);
			}
			metadata(headers);
			const { response, record } = await this.#send("fetch", origin, current, method, headers, body);
			if (includeCredentials) {
				// Cookies are stored before the CORS check, so a response the page cannot read still sets them.
				this.#storeCookies(record, response, { url: current, api: "http", sameSite, topLevelNavigation: false });
			}
			if (tainting === "cors" && !corsCheck(serializedOrigin, credentials === "include", response.headers)) {
				throw new TypeError(
					`CORS check failed for ${current.href} from ${serializedOrigin}: Access-Control-Allow-Origin ${JSON.stringify(
						response.headers.get("access-control-allow-origin"),
					)}, Access-Control-Allow-Credentials ${JSON.stringify(response.headers.get("access-control-allow-credentials"))}, credentials ${credentials}`,
				);
			}
			const location = response.headers.get("location");
			if (REDIRECT_STATUSES.has(response.status) && location !== null) {
				if (urls.length > this.#maxRedirects) {
					throw new TypeError(`more than ${this.#maxRedirects} redirects, starting at ${start.href}`);
				}
				if (!URL.canParse(location, current)) {
					throw new TypeError(`the redirect from ${current.href} has an unparsable Location: ${location}`);
				}
				const next = new URL(location, current);
				if (mode === "cors" && (next.username !== "" || next.password !== "") && next.origin !== origin) {
					throw new TypeError(`a CORS redirect may not carry credentials in the URL: ${next.href}`);
				}
				const nextMethod = redirectedMethod(response.status, method);
				if (nextMethod !== method) {
					body = undefined;
					for (const name of ["content-type", "content-language", "content-encoding", "content-location"]) requestHeaders.delete(name);
				}
				method = nextMethod;
				current = next;
				continue;
			}
			if (tainting === "opaque") {
				// An opaque response: status 0, no headers, no body. The request still reached the server.
				return Response.error();
			}
			if (tainting === "cors") {
				return this.#corsFiltered(response, credentials === "include");
			}
			return response;
		}
	}

	#preflightRefusal(
		response: Response,
		serializedOrigin: string,
		credentials: boolean,
		method: string,
		unsafeNames: readonly string[],
		requestHeaders: Headers,
	): string | undefined {
		if (!corsCheck(serializedOrigin, credentials, response.headers)) {
			return `Access-Control-Allow-Origin ${JSON.stringify(response.headers.get("access-control-allow-origin"))} with Access-Control-Allow-Credentials ${JSON.stringify(response.headers.get("access-control-allow-credentials"))} does not allow this origin${credentials ? " with credentials" : ""}`;
		}
		if (response.status < 200 || response.status > 299) {
			return `the preflight response status is ${response.status}, not 2xx`;
		}
		const methods = headerList(response.headers.get("access-control-allow-methods"));
		const allowed = headerList(response.headers.get("access-control-allow-headers")).map((h) => h.toLowerCase());
		// With credentials, "*" is a literal method or header name, not a wildcard (Fetch section 4.8).
		const anyMethod = !credentials && methods.includes("*");
		if (!methods.includes(method) && !SAFELISTED_METHODS.has(method) && !anyMethod) {
			return `method ${method} is not in Access-Control-Allow-Methods`;
		}
		if (requestHeaders.has("authorization") && !allowed.includes("authorization")) {
			return "Authorization must be named in Access-Control-Allow-Headers; * does not cover it";
		}
		const anyHeader = !credentials && allowed.includes("*");
		const missing = unsafeNames.filter((name) => !allowed.includes(name) && !anyHeader);
		if (missing.length > 0) {
			return `header ${missing.join(", ")} is not in Access-Control-Allow-Headers`;
		}
		return undefined;
	}

	#corsFiltered(response: Response, credentials: boolean): Response {
		const exposed = headerList(response.headers.get("access-control-expose-headers")).map((h) => h.toLowerCase());
		const all = !credentials && exposed.includes("*");
		const headers = new Headers();
		for (const [name, value] of response.headers) {
			if (name === "set-cookie") continue;
			if (SAFELISTED_RESPONSE_HEADERS.has(name) || exposed.includes(name) || all) headers.append(name, value);
		}
		return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
	}
}

/** A document loaded in the browser. Its origin decides what its requests and scripts may do. */
export class Page {
	readonly #browser: Browser;
	readonly url: URL;
	/** The serialized origin, or "null" for a sandboxed document. */
	readonly origin: string;
	/** The response the page was loaded from; undefined for Browser.pageAt. */
	readonly response: Response | undefined;

	constructor(browser: Browser, url: URL, origin: string, response: Response | undefined) {
		this.#browser = browser;
		this.url = url;
		this.origin = origin;
		this.response = response;
	}

	/** Follows a link from this page: a top-level GET. */
	navigate(url: string | URL, init: NavigateInit = {}): Promise<Page> {
		return this.#browser.navigateFrom(this, new URL(url, this.url), init);
	}

	/** Submits an HTML form from this page. A POST form sends the fields as application/x-www-form-urlencoded. */
	submit(action: string | URL, fields: Record<string, string> | URLSearchParams, init: Omit<NavigateInit, "body"> = {}): Promise<Page> {
		const body = new URLSearchParams(fields);
		const url = new URL(action, this.url);
		if (init.method === "GET") {
			url.search = body.toString();
			return this.#browser.navigateFrom(this, url, init);
		}
		return this.#browser.navigateFrom(this, url, { ...init, method: "POST", body });
	}

	/** window.fetch from this page. A CORS failure throws a TypeError, as in a browser. */
	fetch(url: string | URL, init: FetchInit = {}): Promise<Response> {
		return this.#browser.fetchFrom(this, new URL(url, this.url), init);
	}

	/** document.cookie: the cookies a script on this page can read. HttpOnly cookies are left out. */
	get cookie(): string {
		this.#requireOrigin();
		const text = this.#browser.jar.retrieve({ url: this.url, api: "script", sameSite: true, method: "GET", topLevelNavigation: true });
		return Buffer.from(text, "latin1").toString("utf8");
	}

	/** Assigning document.cookie. The outcome says whether the jar kept it. */
	set cookie(value: string) {
		this.setCookie(value);
	}

	/** Like assigning document.cookie, but returns what the jar did. */
	setCookie(value: string): CookieOutcome {
		this.#requireOrigin();
		const octets = Buffer.from(value, "utf8").toString("latin1");
		return this.#browser.jar.receive(octets, { url: this.url, api: "script", sameSite: true, topLevelNavigation: true });
	}

	/** This origin's localStorage. */
	get localStorage(): Map<string, string> {
		this.#requireOrigin();
		return this.#browser.storage(this.origin);
	}

	#requireOrigin(): void {
		if (this.origin === "null") {
			throw new DOMException("a sandboxed document has no cookies or storage", "SecurityError");
		}
	}
}
