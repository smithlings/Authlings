// I AM NOT DONE

// RFC 6265 had no SameSite, so every cookie rode along on every request,
// including a cross-site form POST to the bank: CSRF. RFC 6265bis gives a
// cookie with no SameSite attribute, or an unknown value, the enforcement
// "Default", and the retrieval rule treats Default like Lax: sent on a
// cross-site request only for a top-level navigation with a safe method.
// RFC 6265bis (draft -22) section 5.8.3 lets a cross-site request carry
// such a cookie only when "The same-site-flag is "Lax" or "Default"" and
// "The HTTP request associated with the retrieval uses a "safe" method".
//
//	const safe = new Set(["GET", "HEAD", "OPTIONS", "TRACE"]);
//
// TODO:
//  1. In attach, stop treating "Default" like "None". A Default cookie
//     follows the Lax rule on cross-site requests.

export type SameSite = "Strict" | "Lax" | "None" | "Default";

export interface Retrieval {
	site: "same-site" | "cross-site";
	method: string;
	/** A navigation of the top-level window, not an iframe, fetch or image. */
	topLevel: boolean;
}

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS", "TRACE"]);

/** The cookie's same-site-flag from its SameSite attribute value (section 5.6.7 and section 5.7 step 17). */
export function sameSiteFlag(attributeValue: string | undefined): SameSite {
	switch (attributeValue?.toLowerCase()) {
		case "strict":
			return "Strict";
		case "lax":
			return "Lax";
		case "none":
			return "None";
		default:
			return "Default";
	}
}

/** Whether a cookie with this flag goes on the request (section 5.8.3, step 3). */
export function attach(sameSite: SameSite, retrieval: Retrieval): boolean {
	if (sameSite === "None" || sameSite === "Default" || retrieval.site === "same-site") return true;
	if (sameSite === "Strict") return false;
	return retrieval.topLevel && SAFE_METHODS.has(retrieval.method.toUpperCase());
}
