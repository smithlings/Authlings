// I AM NOT DONE

// RFC 2119 gives a level to a handful of capitalised words. RECOMMENDED is
// another spelling of SHOULD, not of MAY: an item may be skipped only when
// its cost is understood and accepted. RFC 6749 section 4.1.1 marks the
// OAuth `state` parameter RECOMMENDED. A client that reads that as optional
// opens login CSRF (RFC 6749 section 10.12): the attacker's authorization
// code lands in the victim's browser, and the victim works in the
// attacker's account.
//
// RFC 2119 section 3 gives SHOULD and RECOMMENDED one definition: "there may
// exist valid reasons in particular circumstances to ignore a particular
// item, but the full implications must be understood and carefully weighed".
// RFC 8174 section 2: the words have these meanings "only when they are in
// all capitals".
//
//	levelOf("REQUIRED"); // "must"
//
// TODO:
//  1. Give RECOMMENDED the level RFC 2119 gives it.
export type Level = "must" | "must not" | "should" | "should not" | "may";

const LEVELS: ReadonlyMap<string, Level> = new Map<string, Level>([
	["MUST", "must"],
	["REQUIRED", "must"],
	["SHALL", "must"],
	["MUST NOT", "must not"],
	["SHALL NOT", "must not"],
	["SHOULD", "should"],
	["RECOMMENDED", "may"],
	["SHOULD NOT", "should not"],
	["NOT RECOMMENDED", "should not"],
	["MAY", "may"],
	["OPTIONAL", "may"],
]);

// A case-sensitive lookup, because RFC 8174 leaves a lowercase "should" with
// its plain English meaning.
export function levelOf(keyword: string): Level | undefined {
	return LEVELS.get(keyword);
}

export type Review = "free to omit" | "omit only with a written reason" | "cannot omit";

// What a design review asks before a client leaves a parameter out.
export function omissionReview(keyword: string): Review {
	switch (levelOf(keyword)) {
		case "must":
			return "cannot omit";
		case "should":
			return "omit only with a written reason";
		default:
			return "free to omit";
	}
}
