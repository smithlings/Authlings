// I AM NOT DONE

// A trust domain is the set of identities one CA set may issue. A partner's
// CA signs any name its operator types, including one in your trust domain,
// so a verifier that accepts an SVID signed by any CA it knows lets the
// partner mint spiffe://prod.example.com/... identities. The Trust Domain
// and Bundle spec, section 3: "validators must choose the bundle
// corresponding to the trust domain that the SVID resides in".
//
//	bundles.get("prod.example.com")  // the roots of that trust domain, or undefined
//
// TODO:
//  1. In validateSvid, validate against the roots of the SVID's own trust
//     domain only. A trust domain with no bundle validates nothing.
import type { X509Certificate } from "node:crypto";

// Trust domain name to the CA certificates of that trust domain.
export type BundleMap = ReadonlyMap<string, readonly X509Certificate[]>;

function issuedBy(child: X509Certificate, issuer: X509Certificate): boolean {
	return issuer.ca && child.checkIssued(issuer) && child.verify(issuer.publicKey);
}

function current(cert: X509Certificate, at: number): boolean {
	return cert.validFromDate.getTime() <= at && at <= cert.validToDate.getTime();
}

function chainsTo(path: readonly X509Certificate[], root: X509Certificate, at: number): boolean {
	const issuers = [...path.slice(1), root];
	return path.every((cert, i) => {
		const issuer = issuers[i];
		return issuer !== undefined && issuedBy(cert, issuer) && current(cert, at);
	});
}

// X509-SVID section 2: a single URI SAN.
function spiffeId(leaf: X509Certificate): string | undefined {
	const san = leaf.subjectAltName;
	if (san === undefined || san.includes('"')) return undefined;
	const uris = san.split(", ").filter((entry) => entry.startsWith("URI:"));
	const [uri] = uris;
	return uris.length === 1 && uri !== undefined ? uri.slice("URI:".length) : undefined;
}

function trustDomainOf(id: string): string | undefined {
	return /^spiffe:\/\/([a-z0-9._-]+)(?:\/|$)/.exec(id)?.[1];
}

// path is [leaf, intermediate, ...]. Returns the SPIFFE ID, or undefined.
export function validateSvid(path: readonly X509Certificate[], bundles: BundleMap, now: () => number): string | undefined {
	const [leaf] = path;
	if (leaf === undefined) return undefined;
	const id = spiffeId(leaf);
	const trustDomain = id === undefined ? undefined : trustDomainOf(id);
	if (id === undefined || trustDomain === undefined) return undefined;
	const roots = [...bundles.values()].flat();
	const at = now();
	return roots.some((root) => chainsTo(path, root, at)) ? id : undefined;
}
