import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { createMetadataCache, MAX_SECONDS, MIN_SECONDS } from "./metadata_cache_bounds.ts";

export const shipped_failure = "a year-long max-age must be cut to the maximum effective cache duration";

const cimd = "draft-ietf-oauth-client-id-metadata-document-03";
const url = "https://app.example.com/client";
const second = 1000;

function setup(responses: (call: number) => Response): {
	get: () => Promise<Record<string, unknown> | undefined>;
	calls: () => number;
	advance: (seconds: number) => void;
} {
	const clock = createClock(Date.UTC(2026, 11, 14));
	let calls = 0;
	const cache = createMetadataCache(async () => responses(++calls), clock.now);
	return { get: () => cache.get(url), calls: () => calls, advance: (seconds) => clock.advance(seconds * second) };
}

const document = (revision: number): Record<string, unknown> => ({
	client_id: url,
	redirect_uris: [`https://app.example.com/cb/${revision}`],
});
const withCache =
	(cacheControl: string, status = 200): ((call: number) => Response) =>
	(call) =>
		Response.json(document(call), { status, headers: { "cache-control": cacheControl } });

test("a year-long max-age is cut to the maximum, so changed redirect_uris show up within a day", async () => {
	const { get, calls, advance } = setup(withCache("max-age=31536000"));
	await get();
	advance(MAX_SECONDS - 1);
	assert.equal(calls(), 1, "one second before the maximum, the cached copy is still used");
	await get();
	assert.equal(calls(), 1, "no refetch before the maximum");
	advance(1);
	assert.deepEqual(
		await get(),
		document(2),
		`a year-long max-age must be cut to the maximum effective cache duration (${cimd} section 6.2)`,
	);
	assert.equal(calls(), 2, "the document is fetched again once the maximum has passed");
});

test("max-age=0 is raised to the minimum, so a client cannot force a fetch on every request", async () => {
	const { get, calls, advance } = setup(withCache("max-age=0"));
	await get();
	await get();
	advance(MIN_SECONDS - 1);
	await get();
	assert.equal(calls(), 1, `a response is kept for the minimum effective cache duration even when max-age is 0 (${cimd} section 6.2)`);
	advance(1);
	await get();
	assert.equal(calls(), 2, "after the minimum, the document is fetched again");
});

test("a response with no Cache-Control is kept for the minimum", async () => {
	const { get, calls, advance } = setup((call) => Response.json(document(call)));
	await get();
	advance(MIN_SECONDS - 1);
	await get();
	assert.equal(calls(), 1, `with no directives the minimum applies (${cimd} section 6.2)`);
	advance(1);
	await get();
	assert.equal(calls(), 2, "after the minimum, the document is fetched again");
});

test("a max-age inside the bounds is respected", async () => {
	const { get, calls, advance } = setup(withCache("public, max-age=3600"));
	await get();
	advance(3599);
	await get();
	assert.equal(calls(), 1, "an hour is between the bounds, so it is used as sent");
	advance(1);
	await get();
	assert.equal(calls(), 2, "after an hour the document is fetched again");
});

test("an error response is never cached", async () => {
	const { get, calls } = setup((call) =>
		call === 1 ? new Response("down", { status: 500, headers: { "cache-control": "max-age=3600" } }) : Response.json(document(call)),
	);
	assert.equal(await get(), undefined, "a 500 is an error");
	assert.deepEqual(await get(), document(2), `the next request fetches again, because errors are not cached (${cimd} section 6.2)`);
	assert.equal(calls(), 2, "two fetches were made");
});

test("a malformed document is never cached", async () => {
	const { get, calls } = setup((call) =>
		call === 1 ? new Response("{not json", { headers: { "cache-control": "max-age=3600" } }) : Response.json(document(call)),
	);
	assert.equal(await get(), undefined, "unparseable JSON is refused");
	assert.deepEqual(await get(), document(2), `a malformed document is fetched again on the next call (${cimd} section 6.2)`);
	assert.equal(calls(), 2, "two fetches were made");
});
