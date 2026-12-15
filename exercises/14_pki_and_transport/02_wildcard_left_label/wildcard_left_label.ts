// I AM NOT DONE

// A wildcard certificate vouches for every host one label below its domain,
// rogue or buggy ones included. Wider patterns vouch for more: "*.*.example.com"
// or "w*.example.com" reach hosts nobody meant to cover (RFC 9525 section
// 7.1, "Defeating-SSL"). RFC 9525 section 6.3 allows a "*" only when "The
// wildcard character appears only as the complete content of the left-most
// label", and "A wildcard ... can only match one label". Anything else is
// invalid and is ignored. Node's checkHost allows partial wildcards unless
// told otherwise.
//
//	"*.example.com".split(".")  // ["*", "example", "com"]
//
// TODO:
//  1. Replace the glob in matchesPresented with the RFC 9525 rule: compare
//     label by label, let a left-most label that is only "*" match one label,
//     and treat any other "*" as a presented name that matches nothing.
export function matchesPresented(presented: string, reference: string): boolean {
	const pattern = presented.toLowerCase().replaceAll(".", "\\.").replaceAll("*", ".*");
	return new RegExp(`^${pattern}$`).test(reference.toLowerCase());
}

export function presentedDnsNames(san: string | undefined): string[] {
	if (san === undefined || san.includes('"')) return [];
	return san
		.split(", ")
		.filter((entry) => entry.startsWith("DNS:"))
		.map((entry) => entry.slice("DNS:".length));
}

export function matchesHost(san: string | undefined, host: string): boolean {
	return presentedDnsNames(san).some((name) => matchesPresented(name, host));
}
