// I AM NOT DONE

// A service accepts a client certificate and decides what that caller may
// do. Every step has closed a real hole: a leaf must not issue (RFC 5280
// section 6.1.4 (k)), the clock applies to every certificate (4.1.2.5), the
// EKU must list clientAuth (4.2.1.12), the identity is the one URI SAN
// (X509-SVID section 2), a trust domain validates only against its own
// bundle (Trust Domain and Bundle section 3), and a lookup by a name the
// caller controls must not reach Object.prototype (a SPIFFE path may
// contain "constructor"). Three of these are broken below.
//
//	new Map([["billing", ["invoices:write"]]]).get("constructor")  // undefined
//
// TODO:
//  1. Require clientAuth in the EKU for a client (the table is wrong).
//  2. Validate against the bundle of the SVID's trust domain only.
//  3. Look grants up in a Map, so a name like "constructor" finds nothing.
import type { X509Certificate } from "node:crypto";

export type BundleMap = ReadonlyMap<string, readonly X509Certificate[]>;

export interface Caller {
	identity: string;
	scopes: readonly string[];
}

const clientAuth = "1.3.6.1.5.5.7.3.2"; // id-kp-clientAuth

// EKU OIDs that let a certificate authenticate a TLS client.
const clientOids: readonly string[] = [clientAuth, "1.3.6.1.5.5.7.3.1"];

// Service account name to scopes.
const grants: Record<string, readonly string[]> = {
	billing: ["invoices:write"],
	exporter: ["reports:read"],
};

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

function uriSan(cert: X509Certificate): string | undefined {
	const san = cert.subjectAltName;
	if (san === undefined || san.includes('"')) return undefined;
	const uris = san.split(", ").filter((entry) => entry.startsWith("URI:"));
	const [uri] = uris;
	return uris.length === 1 && uri !== undefined ? uri.slice("URI:".length) : undefined;
}

// SPIFFE-ID section 2.1 and 2.2, and X509-SVID section 3.1: a leaf has a
// non-root path.
function parse(id: string): { trustDomain: string; segments: string[] } | undefined {
	const match = /^spiffe:\/\/([a-z0-9._-]+)((?:\/[a-zA-Z0-9._-]+)+)$/.exec(id);
	if (match === null) return undefined;
	const segments = (match[2] ?? "").slice(1).split("/");
	if (segments.some((segment) => segment === "." || segment === "..")) return undefined;
	return { trustDomain: match[1] ?? "", segments };
}

// path is [leaf, intermediate, ...].
export function authorize(path: readonly X509Certificate[], bundles: BundleMap, now: () => number): Caller | undefined {
	const [leaf] = path;
	if (leaf === undefined) return undefined;
	const purposes: readonly string[] = leaf.keyUsage ?? [];
	if (!purposes.some((oid) => clientOids.includes(oid))) return undefined;
	const identity = uriSan(leaf);
	const parsed = identity === undefined ? undefined : parse(identity);
	if (identity === undefined || parsed === undefined) return undefined;
	const at = now();
	const roots = [...bundles.values()].flat();
	if (!roots.some((root) => chainsTo(path, root, at))) return undefined;
	const name = parsed.segments.at(-1) ?? "";
	const scopes = grants[name];
	return scopes === undefined ? undefined : { identity, scopes };
}
