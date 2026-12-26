// I AM NOT DONE

// An SSH user certificate lists the user names it may log in as. The old
// OpenSSH PROTOCOL.certkeys said: "a zero-length "valid principals" field
// means the certificate is valid for any principal". A CA that signs a
// certificate with no principals then hands out a login for every account
// (CVE-2024-7594, HashiCorp Vault's SSH secrets engine: a certificate "could
// be used to authenticate as any user on the host"). OpenSSH 10.3 "treats an
// empty principals section as never matching any principal", and
// draft-miller-ssh-cert-06 section 2.1 has the verifier check "that at least
// one of the listed certificate principals is accepted":
//
//	cert.principals.includes(username)   // false when the list is empty
//
// TODO:
//  1. Make a certificate with no principals match no user name.
export interface SshCertificate {
	keyId: string;
	principals: readonly string[];
	validAfter: number;
	validBefore: number;
}

/** Whether a certificate from a trusted CA may log in as username at time now. */
export function certificateAllows(cert: SshCertificate, username: string, now: number): boolean {
	if (now < cert.validAfter || now >= cert.validBefore) return false;
	return cert.principals.length === 0 || cert.principals.includes(username);
}
