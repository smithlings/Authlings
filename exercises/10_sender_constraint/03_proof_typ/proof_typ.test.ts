import assert from "node:assert/strict";
import { test } from "node:test";
import { newClient, ORIGIN, proof, T0_SECONDS } from "../fixtures/dpop.ts";
import { readProof } from "./proof_typ.ts";

export const shipped_failure = "a JWT with typ JWT must not pass as a DPoP proof";

const claims = { htm: "GET", htu: `${ORIGIN}/accounts/42`, iat: T0_SECONDS, jti: "a7Kq0rWm2yT3" };

test("a JWT signed by the client's key for another protocol is refused as a proof", async () => {
	const client = await newClient();
	const other = await proof(client, { claims, header: { typ: "JWT" } });
	await assert.rejects(
		readProof(other),
		"a JWT with typ JWT must not pass as a DPoP proof, even when its key and claims fit (RFC 9449 section 4.3 check 4)",
	);
});

test("a proof with no typ, or another explicit type, is refused", async () => {
	const client = await newClient();
	for (const typ of [undefined, "kb+jwt", "at+jwt", "dpop"]) {
		const other = await proof(client, { claims, header: { typ } });
		await assert.rejects(readProof(other), `typ ${String(typ)} must be refused: only dpop+jwt is a proof (RFC 9449 section 4.2)`);
	}
});

test("a proof typed dpop+jwt and signed by its own key is read", async () => {
	const client = await newClient();
	const read = await readProof(await proof(client, { claims }));
	assert.equal(read.htu, `${ORIGIN}/accounts/42`, "a correct proof must be accepted");
});

test("a proof whose signature does not match its jwk is refused", async () => {
	const [client, attacker] = [await newClient(), await newClient()];
	const swapped = await proof(attacker, { claims, header: { jwk: client.jwk } });
	await assert.rejects(readProof(swapped), "the signature must verify with the header's own key (RFC 9449 section 4.3 check 6)");
});
