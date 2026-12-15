// I AM NOT DONE

// An authorization server that supports Client ID Metadata Documents fetches
// whatever URL a client names. A hostname is only a label: attacker.invalid
// can resolve to 169.254.169.254, the cloud metadata service, and the server
// would hand its own credentials to the client (SSRF). Check the addresses
// the name resolves to, then connect to one of those addresses.
// draft-ietf-oauth-client-id-metadata-document-03 section 10.7:
// authorization servers "MUST NOT fetch a Client ID Metadata Document URL ...
// that resolve to special-use IP addresses as defined in [RFC6890]". Section
// 6: no automatic redirects. Section 10.11: read at most 5 kilobytes.
//
//	addresses.some(isSpecialUse); // any one bad address is enough to refuse
//
// TODO:
//  1. In fetchClientMetadata, resolve the hostname and refuse when it has no
//     address or any address is special-use. Check the resolved addresses,
//     not the hostname string.

export const MAX_BYTES = 5120;

export interface FetchDeps {
	/** The addresses a hostname resolves to, as the system resolver would answer. */
	resolve(hostname: string): Promise<string[]>;
	/** Connects to address (not to the hostname) and sends the request. */
	fetch(url: string, init: { address: string; redirect: "manual"; headers: Record<string, string> }): Promise<Response>;
}

/** Hextets of an IPv6 address, or undefined when it is not one. */
function hextets(address: string): number[] | undefined {
	let text = address;
	const tail = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(text);
	if (tail) {
		const [a = 0, b = 0, c = 0, d = 0] = tail.slice(1).map(Number);
		text = `${text.slice(0, tail.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
	}
	const halves = text.split("::");
	if (halves.length > 2) return undefined;
	const head = halves[0] === "" ? [] : (halves[0] ?? "").split(":");
	const rest = halves[1] === undefined || halves[1] === "" ? [] : halves[1].split(":");
	const fill = halves.length === 2 ? 8 - head.length - rest.length : 0;
	if (fill < 0 || (halves.length === 1 && head.length !== 8)) return undefined;
	const groups = [...head, ...Array<string>(fill).fill("0"), ...rest].map((group) => Number.parseInt(group, 16));
	return groups.length === 8 && groups.every((group) => group >= 0 && group <= 0xffff) ? groups : undefined;
}

function isSpecialIPv4(a: number, b: number, c: number): boolean {
	return (
		a === 0 ||
		a === 10 ||
		a === 127 ||
		a >= 224 ||
		(a === 100 && b >= 64 && b <= 127) ||
		(a === 169 && b === 254) ||
		(a === 172 && b >= 16 && b <= 31) ||
		(a === 192 && b === 0 && (c === 0 || c === 2)) ||
		(a === 192 && b === 168) ||
		(a === 198 && (b === 18 || b === 19)) ||
		(a === 198 && b === 51 && c === 100) ||
		(a === 203 && b === 0 && c === 113)
	);
}

/** Whether an address is one RFC 6890 sets aside: loopback, private, link-local, documentation and the like. */
export function isSpecialUse(address: string): boolean {
	const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(address);
	if (v4) {
		const [a = 0, b = 0, c = 0] = v4.slice(1).map(Number);
		return isSpecialIPv4(a, b, c);
	}
	const groups = hextets(address);
	// An address that is neither v4 nor v6 is not one to connect to.
	if (groups === undefined) return true;
	const [g0 = 0, g1 = 0, g2 = 0, g3 = 0, g4 = 0, g5 = 0, g6 = 0, g7 = 0] = groups;
	if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0) {
		// An IPv4-mapped address such as ::ffff:127.0.0.1 is judged by the v4 inside; ::, ::1 and ::a.b.c.d are all special.
		return g5 !== 0xffff || isSpecialIPv4(g6 >> 8, g6 & 0xff, g7 >> 8);
	}
	return (
		(g0 & 0xfe00) === 0xfc00 ||
		(g0 & 0xffc0) === 0xfe80 ||
		(g0 & 0xff00) === 0xff00 ||
		(g0 === 0x2001 && g1 === 0xdb8) ||
		(g0 === 0x64 && g1 === 0xff9b)
	);
}

async function readCapped(response: Response): Promise<string | undefined> {
	const reader = response.body?.getReader();
	if (reader === undefined) return undefined;
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.byteLength;
		if (total > MAX_BYTES) {
			await reader.cancel();
			return undefined;
		}
		chunks.push(value);
	}
	return new TextDecoder().decode(Buffer.concat(chunks));
}

/** The Client ID Metadata Document at clientId, or undefined when it must not or cannot be fetched. */
export async function fetchClientMetadata(clientId: string, deps: FetchDeps): Promise<Record<string, unknown> | undefined> {
	const url = URL.parse(clientId);
	if (url === null || url.protocol !== "https:") return undefined;
	const host = url.hostname.replace(/^\[|\]$/g, "");
	// Only a hostname written as an address is checked, and the name's real addresses never are.
	if (/^[\d.]+$|:/.test(host) && isSpecialUse(host)) return undefined;
	const [address] = await deps.resolve(host);
	if (address === undefined) return undefined;
	const response = await deps.fetch(clientId, { address, redirect: "manual", headers: { accept: "application/json" } });
	// Section 6: anything but 200 is an error, and a redirect is not followed.
	if (response.status !== 200) return undefined;
	const text = await readCapped(response);
	if (text === undefined) return undefined;
	try {
		const document: unknown = JSON.parse(text);
		return typeof document === "object" && document !== null && !Array.isArray(document)
			? (document as Record<string, unknown>)
			: undefined;
	} catch {
		return undefined;
	}
}
