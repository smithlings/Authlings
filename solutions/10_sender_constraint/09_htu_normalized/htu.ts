// Two spellings of one URI must compare equal, and two different URIs must
// not. A prefix test gets both wrong: it refuses `HTTPS://API.example.com:443`
// and accepts a proof made for `/accounts/4` on `/accounts/42`. Normalize
// both sides, drop query and fragment, then compare the whole string.
//
// Attack: a proof captured on one path (or made for the bare origin) is
// replayed on every path it is a prefix of. RFC 9449 section 4.3: "servers
// SHOULD employ syntax-based normalization (Section 6.2.2 of [RFC3986]) and
// scheme-based normalization (Section 6.2.3 of [RFC3986]) before comparing
// the htu claim." normalizeHtu below does both.
//
//	normalizeHtu("HTTPS://API.example.com:443/a/./%7e?q")  // "https://api.example.com/a/~"
//
// TODO:
//  1. Make htuMatches run both sides through normalizeHtu and compare the
//     results with ===. A side that does not normalize never matches.
const UNRESERVED = /^[A-Za-z0-9\-._~]$/;

export function normalizeHtu(value: string): string | undefined {
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		return undefined;
	}
	if (url.protocol !== "https:" && url.protocol !== "http:") return undefined;
	if (url.username !== "" || url.password !== "") return undefined;
	const path = url.pathname.replace(/%[0-9A-Fa-f]{2}/g, (sequence) => {
		const char = String.fromCharCode(Number.parseInt(sequence.slice(1), 16));
		return UNRESERVED.test(char) ? char : sequence.toUpperCase();
	});
	return `${url.protocol}//${url.host}${path}`;
}

/** True when the proof's htu names the URI this request was sent to. */
export function htuMatches(htu: string, requestUri: string): boolean {
	const expected = normalizeHtu(requestUri);
	return expected !== undefined && normalizeHtu(htu) === expected;
}
