// I AM NOT DONE

// Soft-fail revocation accepts a certificate when its status cannot be
// fetched. The attacker who holds a stolen key is the one on the network
// path, so they block the CRL or OCSP fetch and soft-fail lets them in.
// Let's Encrypt turned OCSP off on 2025-08-06 and publishes CRLs only. The
// other answer is a certificate too short-lived to need revoking. CA/B
// Forum Baseline Requirements 1.6.1: a "Short-lived Subscriber Certificate"
// has "a Validity Period less than or equal to 7 days (604,800 seconds)",
// and a CA "MAY support revocation of Short-lived Subscriber Certificates"
// (4.9.1.1). The Validity Period counts "from notBefore through notAfter,
// inclusive".
//
//	const status = await fetchStatus();  // "good", "revoked" or "unavailable"
//
// TODO:
//  1. Choose what the policy does when the status cannot be fetched.
export interface RevocationPolicy {
	whenStatusUnavailable: "accept" | "reject";
	shortLivedSeconds: number;
}

export const policy: RevocationPolicy = {
	whenStatusUnavailable: "accept",
	shortLivedSeconds: 604_800,
};

export type Status = "good" | "revoked" | "unavailable";

export interface Certificate {
	notBefore: number;
	notAfter: number;
}

export async function acceptStatus(cert: Certificate, fetchStatus: () => Promise<Status>): Promise<boolean> {
	// Both ends are inside the period, so a period one second long has
	// notAfter equal to notBefore.
	const validitySeconds = (cert.notAfter - cert.notBefore) / 1000 + 1;
	if (validitySeconds <= policy.shortLivedSeconds) return true;
	const status = await fetchStatus();
	if (status === "unavailable") return policy.whenStatusUnavailable === "accept";
	return status === "good";
}
