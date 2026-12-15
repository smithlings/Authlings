// I AM NOT DONE

// The JWS "typ" header is a media type. "at+jwt" is short for
// "application/at+jwt", and media types compare case-insensitively, so a
// verifier must accept all spellings of the one type and nothing else.
// Exact matching on one spelling refuses valid tokens, and the usual patch,
// endsWith("jwt"), lets an ID token (typ "JWT") pass as an access token:
// cross-JWT confusion. RFC 8725bis (draft -10) section 3.11: "recipients
// using the media type value MUST treat a "typ" value with no "/" as if
// "application/" were prepended". Section 3.11 also notes "a "typ" value of
// "JWT" ... does not constitute effective explicit typing".
//
//	"Application/AT+JWT".toLowerCase(); // "application/at+jwt"
//
// TODO:
//  1. Turn typ into its full media type: lower case, and with
//     "application/" in front when it has no "/". Compare that with the
//     full media type of expected.

function mediaType(typ: string): string {
	const lower = typ.toLowerCase();
	return lower.includes("/") ? lower : `application/${lower}`;
}

/** Whether the header's typ names the expected media type, given in short form such as "at+jwt". */
export function hasType(header: Record<string, unknown>, expected: string): boolean {
	const typ = header.typ;
	if (typeof typ !== "string") return false;
	return mediaType(typ) === expected;
}
