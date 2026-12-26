import assert from "node:assert/strict";
import { test } from "node:test";
import { accessClaims, secretSigner, sign, start } from "../fixtures/tokens.ts";
import { type ReadFile, verifyJwt } from "./kid_sanitize.ts";

export const shipped_failure = "a kid with path characters must be refused";

const robots = "User-agent: *\nDisallow: /admin\n";

function disk(): { reads: string[]; readFile: ReadFile; secret: string } {
	const secret = crypto.randomUUID();
	const files = new Map([
		["/srv/keys/key-1", secret],
		["/srv/public/robots.txt", robots],
	]);
	const reads: string[] = [];
	return {
		reads,
		secret,
		readFile: async (path) => {
			reads.push(path);
			return files.get(path);
		},
	};
}

test("a kid that walks out of the key directory is refused", async () => {
	const { readFile } = disk();
	const signer = await secretSigner(new TextEncoder().encode(robots));
	for (const kid of ["../public/robots.txt", "key-1/../../public/robots.txt"]) {
		const forged = await sign({ alg: "HS256", kid }, accessClaims(start, { sub: "admin" }), signer);
		assert.equal(
			await verifyJwt(forged, readFile),
			undefined,
			`a kid with path characters must be refused before the lookup: ${kid} (RFC 8725 section 3.10)`,
		);
	}
});

test("a hostile kid never reaches the file system", async () => {
	const { reads, readFile } = disk();
	const signer = await secretSigner(new TextEncoder().encode("x"));
	for (const kid of ["/srv/public/robots.txt", "' OR '1'='1", "key-1\u0000.pem", "", "k".repeat(65)]) {
		await verifyJwt(await sign({ alg: "HS256", kid }, accessClaims(start), signer), readFile);
	}
	assert.deepEqual(reads, [], "kid values outside the allowed alphabet are refused before any read");
});

test("a plain kid selects its key", async () => {
	const { readFile, secret } = disk();
	const token = await sign({ alg: "HS256", kid: "key-1" }, accessClaims(start), await secretSigner(new TextEncoder().encode(secret)));
	assert.ok(await verifyJwt(token, readFile), "a kid made of letters, digits, hyphens and underscores still works");
});
