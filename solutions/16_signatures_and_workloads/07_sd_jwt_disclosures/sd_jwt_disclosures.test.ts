import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { test } from "node:test";
import { es256KeyPair } from "#kit/keys.ts";
import { digest, disclosure, issue, present } from "../sd_jwt/sd_jwt.ts";
import { verifySdJwt } from "./sd_jwt_disclosures.ts";

export const shipped_failure = "a Disclosure the issuer never signed must be refused";

const plain = { iss: "https://issuer.example.com", sub: "user_42", given_name: "Alice" };
const selective = { family_name: "Smith", email: "alice@example.com" };

test("a Disclosure the issuer never signed is refused", async () => {
	const { publicKey, privateKey } = await es256KeyPair();
	const { jwt, disclosures } = await issue({ plain, selective, decoys: 2 }, privateKey);
	const forged = disclosure("age_over_21", true);
	assert.equal(
		await verifySdJwt(present(jwt, [disclosures.family_name ?? "", forged]), publicKey),
		undefined,
		"a Disclosure the issuer never signed must be refused: its digest is not in _sd (RFC 9901 section 7.1 step 5)",
	);
});

test("a Disclosure with a changed value is refused", async () => {
	const { publicKey, privateKey } = await es256KeyPair();
	const { jwt } = await issue({ plain, selective }, privateKey);
	const changed = disclosure("email", "mallory@example.com");
	assert.equal(
		await verifySdJwt(present(jwt, [changed]), publicKey),
		undefined,
		"a new salt or value gives a new digest, which the issuer did not sign (RFC 9901 section 4.2.3)",
	);
});

test("regression check: a Disclosure for a claim the issuer sent in the clear is refused", async () => {
	const { publicKey, privateKey } = await es256KeyPair();
	const { jwt } = await issue({ plain, selective }, privateKey);
	assert.equal(
		await verifySdJwt(present(jwt, [disclosure("sub", "admin")]), publicKey),
		undefined,
		"a holder cannot overwrite the subject",
	);
});

test("regression check: signed Disclosures reveal their claims and decoys are ignored", async () => {
	const { publicKey, privateKey } = await es256KeyPair();
	const { jwt, disclosures } = await issue({ plain, selective, decoys: 3 }, privateKey);
	const claims = await verifySdJwt(present(jwt, [disclosures.family_name ?? ""]), publicKey);
	assert.deepEqual(claims, { ...plain, family_name: "Smith" }, "the disclosed claim appears, the withheld one and the decoys do not");
});

test("regression check: a holder may withhold every Disclosure", async () => {
	const { publicKey, privateKey } = await es256KeyPair();
	const { jwt } = await issue({ plain, selective }, privateKey);
	assert.deepEqual(await verifySdJwt(present(jwt, []), publicKey), plain, "only the claims in the clear remain");
});

test("regression check: an SD-JWT whose issuer signature fails is refused", async () => {
	const { publicKey, privateKey } = await es256KeyPair();
	const { jwt, disclosures } = await issue({ plain, selective }, privateKey);
	const [header, , signature] = jwt.split(".");
	const tampered = `${header}.${Buffer.from(JSON.stringify({ ...plain, sub: "admin" })).toString("base64url")}.${signature}`;
	assert.equal(
		await verifySdJwt(present(tampered, [disclosures.email ?? ""]), publicKey),
		undefined,
		"the Issuer-signed JWT must verify (RFC 9901 section 7.1 step 2)",
	);
});

test("regression check: an unknown _sd_alg is refused", async () => {
	const { publicKey, privateKey } = await es256KeyPair();
	const { jwt, disclosures } = await issue({ plain, selective, sdAlg: "md5" }, privateKey);
	assert.equal(
		await verifySdJwt(present(jwt, [disclosures.email ?? ""]), publicKey),
		undefined,
		"a digest algorithm the verifier does not trust is refused (RFC 9901 section 7.1 step 2d)",
	);
});

test("regression check: the Disclosure of RFC 9901 section 4.2.3 hashes to the published digest", () => {
	const rfcDisclosure = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0";
	assert.equal(
		digest(rfcDisclosure),
		"X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0",
		"the digest covers the base64url text of the Disclosure",
	);
});
