import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { certificateAllows, type SshCertificate } from "./ssh_cert_empty_principals.ts";

export const shipped_failure = "a certificate with no principals must match no one";

const clock = createClock(Date.UTC(2026, 11, 1, 12));
const issued = (principals: readonly string[]): SshCertificate => ({
	keyId: "vault-token-alice",
	principals,
	validAfter: clock.now() - 60_000,
	validBefore: clock.now() + 3_600_000,
});

test("regression check: a listed principal may log in", () => {
	assert.equal(certificateAllows(issued(["deploy"]), "deploy", clock.now()), true);
});

test("regression check: an unlisted principal may not", () => {
	assert.equal(certificateAllows(issued(["deploy"]), "root", clock.now()), false);
});

test("a certificate with no principals matches no one", () => {
	const cert = issued([]);
	for (const username of ["root", "deploy", "alice"]) {
		assert.equal(
			certificateAllows(cert, username, clock.now()),
			false,
			`a certificate with no principals must match no one, including ${username} (draft-miller-ssh-cert-06 section 2.1)`,
		);
	}
});

test("regression check: a certificate is refused outside its validity", () => {
	assert.equal(certificateAllows(issued(["deploy"]), "deploy", clock.now() + 3_600_000), false, "validBefore ends the certificate");
});
