import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { breachCount, type Service } from "./breached.ts";

export const shipped_failure = "5 hex characters";

const sha1 = (text: string): string => createHash("sha1").update(text, "utf8").digest("hex").toUpperCase();

/** Answers like the range API: suffixes and counts, padded with count 0 rows on request. */
function fakeRangeApi(corpus: ReadonlyMap<string, number>, padWith: readonly string[] = []): { service: Service; seen: Request[] } {
	const seen: Request[] = [];
	const service: Service = async (request) => {
		seen.push(request);
		const match = /^\/range\/([0-9A-F]{5})$/.exec(new URL(request.url).pathname);
		if (!match) return new Response("bad prefix", { status: 404 });
		const prefix = match[1] as string;
		const rows: string[] = [];
		for (const [password, count] of corpus) {
			const hash = sha1(password);
			if (hash.startsWith(prefix)) rows.push(`${hash.slice(5)}:${count}`);
		}
		if (request.headers.get("Add-Padding") === "true") {
			for (const hash of padWith) if (hash.startsWith(prefix)) rows.push(`${hash.slice(5)}:0`);
			rows.push("0000000000000000000000000000000000A:0", "0000000000000000000000000000000000B:0");
		}
		return new Response(rows.join("\r\n"), { status: 200 });
	};
	return { service, seen };
}

const corpus = new Map([
	["password", 10_000_000],
	["letmein", 300_000],
]);

test("only the 5 hex characters of the SHA-1 leave the machine", async () => {
	const { service, seen } = fakeRangeApi(corpus);
	await breachCount("correct horse battery staple", service).catch(() => undefined);
	assert.equal(seen.length, 1, "one request to the range API");
	const hash = sha1("correct horse battery staple");
	const path = new URL((seen[0] as Request).url).pathname;
	assert.equal(
		path,
		`/range/${hash.slice(0, 5)}`,
		"the request path is /range/ plus 5 hex characters of the SHA-1 and nothing else (k-anonymity, HIBP API v3)",
	);
	assert.equal(new URL((seen[0] as Request).url).search, "", "nothing more of the hash or the password travels in the query");
});

test("the request asks for padding", async () => {
	const { service, seen } = fakeRangeApi(corpus);
	await breachCount("letmein", service);
	assert.equal(
		(seen[0] as Request).headers.get("Add-Padding"),
		"true",
		"padding hides how many real suffixes share the prefix (HIBP API v3)",
	);
});

test("a breached password is found with its count, a clean one is not", async () => {
	const { service } = fakeRangeApi(corpus);
	assert.equal(await breachCount("password", service), 10_000_000);
	assert.equal(await breachCount("letmein", service), 300_000);
	assert.equal(await breachCount("correct horse battery staple", service), 0);
});

test("a padded row with count 0 is not a breach", async () => {
	const clean = "correct horse battery staple";
	const { service } = fakeRangeApi(corpus, [sha1(clean)]);
	assert.equal(await breachCount(clean, service), 0, "padded rows always have a count of 0 and are discarded (HIBP API v3)");
});

test("a failing service is an error, not a clean password", async () => {
	await assert.rejects(breachCount("password", async () => new Response("", { status: 503 })));
});
