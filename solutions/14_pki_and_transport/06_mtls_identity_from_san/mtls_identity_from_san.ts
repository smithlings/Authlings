// In mutual TLS the server learns who the client is from its certificate.
// The subject is a display string: "CN=billing-sandbox" contains "CN=billing",
// and Node itself once printed subjects so that one RDN could pose as two
// (CVE-2021-44533). The identity is the URI SAN the CA put there, compared
// whole. X509-SVID section 2: "An X.509 SVID MUST contain exactly one URI
// SAN", and "Validators encountering an SVID containing more than one URI
// SAN MUST reject the SVID."
//
//	cert.subjectAltName  // "URI:spiffe://prod.example.com/ns/payments/sa/billing"
//
// TODO:
//  1. Make clientIdentity return the certificate's one URI SAN, and
//     undefined when it has none or more than one.
import type { X509Certificate } from "node:crypto";

const allowed = new Set(["spiffe://prod.example.com/ns/payments/sa/billing"]);

export function clientIdentity(cert: X509Certificate): string | undefined {
	const san = cert.subjectAltName;
	// Node quotes values that contain separators (the CVE-2021-44532 fix);
	// no valid SPIFFE ID needs one.
	if (san === undefined || san.includes('"')) return undefined;
	const uris = san
		.split(", ")
		.filter((entry) => entry.startsWith("URI:"))
		.map((entry) => entry.slice("URI:".length));
	return uris.length === 1 ? uris[0] : undefined;
}

export function mayCallBilling(cert: X509Certificate): boolean {
	const identity = clientIdentity(cert);
	return identity !== undefined && allowed.has(identity);
}
