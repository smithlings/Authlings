import assert from "node:assert/strict";
import { test } from "node:test";
import { replayFromLog } from "./stolen_token.ts";

export const shipped_failure = "a bearer token copied from a log line must work for the attacker";

const tokens = new Map([["mF_9.B5f-4.1JqM", "user-4417"]]);
const log: string[] = [];

// A photo API that logs every request, headers included, as many debug
// middlewares do.
async function photoApi(request: Request): Promise<Response> {
	log.push(`${request.method} ${new URL(request.url).pathname} authorization: ${request.headers.get("authorization") ?? "-"}`);
	const [scheme, token] = (request.headers.get("authorization") ?? "").split(" ");
	const user = scheme === "Bearer" && token !== undefined ? tokens.get(token) : undefined;
	if (user === undefined) return new Response(null, { status: 401, headers: { "www-authenticate": "Bearer" } });
	return Response.json({ owner: user, albums: ["Lisbon 2026"] });
}

test("a bearer token copied from a log works for whoever sends it", async () => {
	await photoApi(new Request("https://api.example.com/albums", { headers: { authorization: "Bearer mF_9.B5f-4.1JqM" } }));
	const leaked = log.at(-1) ?? "";

	const response = await photoApi(replayFromLog(leaked, "https://api.example.com/albums"));
	assert.equal(
		response.status,
		200,
		"a bearer token copied from a log line must work for the attacker: the API cannot tell who holds it (RFC 6750 section 1.2)",
	);
	assert.deepEqual(await response.json(), { owner: "user-4417", albums: ["Lisbon 2026"] }, "the attacker reads the victim's albums");
});

test("a log line without a token gives the attacker nothing", () => {
	assert.throws(() => replayFromLog("GET /albums authorization: -", "https://api.example.com/albums"));
});
