// I AM NOT DONE

// One CA often issues both server and client certificates. If a client
// accepts any of them as a server, an authorized client can impersonate
// the server to another client: the man-in-the-middle OpenVPN's
// --remote-cert-tls option exists to stop. RFC 5280 section 4.2.1.12: "the
// certificate MUST only be used for one of the purposes indicated", and
// applications "MAY require that the extended key usage extension be
// present". The CA/B Forum Baseline Requirements (7.1.2.7.10) make
// id-kp-serverAuth a MUST in every TLS server certificate.
//
//	cert.keyUsage  // the EKU OIDs, e.g. ["1.3.6.1.5.5.7.3.2"], or undefined
//
// TODO:
//  1. Fix the accepts table: each purpose accepts only its own OID. A
//     certificate with no EKU is usable for nothing here.
import type { X509Certificate } from "node:crypto";

export type Purpose = "server" | "client";

const serverAuth = "1.3.6.1.5.5.7.3.1"; // id-kp-serverAuth
const clientAuth = "1.3.6.1.5.5.7.3.2"; // id-kp-clientAuth

// The EKU OIDs that let a certificate serve each purpose.
const accepts: Record<Purpose, readonly string[]> = {
	server: [serverAuth, clientAuth],
	client: [serverAuth, clientAuth],
};

export function usableFor(cert: X509Certificate, purpose: Purpose): boolean {
	// Node types keyUsage as string[], but it is undefined when the
	// certificate has no EKU extension.
	const purposes: readonly string[] | undefined = cert.keyUsage;
	return purposes?.some((oid) => accepts[purpose].includes(oid)) ?? false;
}
