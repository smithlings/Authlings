import assert from "node:assert/strict";
import { test } from "node:test";
import { newClient, proof } from "../fixtures/dpop.ts";
import { readProof } from "./proof_key.ts";

export const shipped_failure = "a proof whose jwk carries d must be refused";

test("a proof whose header carries the client's private key is refused", async () => {
	const client = await newClient();
	const leaked = await crypto.subtle.exportKey("jwk", client.keys.privateKey);
	const { kty, crv, x, y, d } = leaked;
	const leaky = await proof(client, { header: { jwk: { kty, crv, x, y, d } } });
	await assert.rejects(
		readProof(leaky),
		"a proof whose jwk carries d must be refused outright: the client is publishing its key (RFC 9449 section 4.3 check 7)",
	);
});

test("every private or symmetric member is refused", async () => {
	const client = await newClient();
	for (const member of ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]) {
		const leaky = await proof(client, { header: { jwk: { ...client.jwk, [member]: "AQAB" } } });
		await assert.rejects(readProof(leaky), `a jwk with ${member} must be refused (RFC 9449 section 4.2, RFC 7518 section 6)`);
	}
});

test("a proof with a public jwk is read", async () => {
	const client = await newClient();
	const read = await readProof(await proof(client));
	assert.equal(read.htm, "GET", "a proof with only public members must be accepted");
});
