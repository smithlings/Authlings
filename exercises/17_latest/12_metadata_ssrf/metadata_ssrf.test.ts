import assert from "node:assert/strict";
import { test } from "node:test";
import { type FetchDeps, fetchClientMetadata } from "./metadata_ssrf.ts";

export const shipped_failure = "resolves to 169.254.169.254, so it must not be fetched";

const cimd = "draft-ietf-oauth-client-id-metadata-document-03";
const document = { client_id: "https://app.example.com/client", client_name: "Example App", redirect_uris: ["https://app.example.com/cb"] };

interface Call {
	url: string;
	address: string;
	redirect: string;
}

function deps(dns: Record<string, string[]>, respond: () => Response): { deps: FetchDeps; calls: Call[] } {
	const calls: Call[] = [];
	return {
		calls,
		deps: {
			resolve: async (hostname) => dns[hostname] ?? [],
			fetch: async (url, init) => {
				calls.push({ url, address: init.address, redirect: init.redirect });
				return respond();
			},
		},
	};
}

const json = (body: unknown): Response => Response.json(body);

test("a client on a public address is fetched, at the address that was checked", async () => {
	const { deps: d, calls } = deps({ "app.example.com": ["93.184.216.34"] }, () => json(document));
	assert.deepEqual(await fetchClientMetadata("https://app.example.com/client", d), document, "a public client must be fetched");
	assert.deepEqual(
		calls,
		[{ url: "https://app.example.com/client", address: "93.184.216.34", redirect: "manual" }],
		`connect to the checked address, without following redirects (${cimd} section 6)`,
	);
});

test("a hostname that resolves to a special-use address is never fetched", async () => {
	const cases: [string, string[]][] = [
		["169.254.169.254", ["169.254.169.254"]],
		["127.0.0.1", ["127.0.0.1"]],
		["10.0.0.5", ["10.0.0.5"]],
		["192.168.1.10", ["192.168.1.10"]],
		["100.64.0.1", ["100.64.0.1"]],
		["::1", ["::1"]],
		["::ffff:127.0.0.1", ["::ffff:127.0.0.1"]],
		["::ffff:7f00:1", ["::ffff:7f00:1"]],
		["fe80::1", ["fe80::1"]],
		["fd00:ec2::254", ["fd00:ec2::254"]],
		["one public, one private", ["93.184.216.34", "10.0.0.5"]],
	];
	for (const [label, addresses] of cases) {
		const { deps: d, calls } = deps({ "rebind.attacker.invalid": addresses }, () => json(document));
		const result = await fetchClientMetadata("https://rebind.attacker.invalid/client", d);
		assert.equal(result, undefined, `rebind.attacker.invalid resolves to ${label}, so it must not be fetched (${cimd} section 10.7)`);
		assert.equal(calls.length, 0, `no request may be sent when a resolved address is special-use: ${label} (${cimd} section 10.7)`);
	}
});

test("a name that does not resolve is not fetched", async () => {
	const { deps: d, calls } = deps({}, () => json(document));
	assert.equal(await fetchClientMetadata("https://nowhere.invalid/client", d), undefined, "a name with no address cannot be fetched");
	assert.equal(calls.length, 0, "no request is sent without an address to check");
});

test("a redirect is not followed", async () => {
	const { deps: d, calls } = deps(
		{ "app.example.com": ["93.184.216.34"] },
		() => new Response(null, { status: 302, headers: { location: "http://169.254.169.254/latest/meta-data/" } }),
	);
	assert.equal(
		await fetchClientMetadata("https://app.example.com/client", d),
		undefined,
		`a 302 is an error and is never followed to the metadata service (${cimd} section 6)`,
	);
	assert.equal(calls.length, 1, "one request is made");
});

test("a response larger than 5 kilobytes is refused without reading it all", async () => {
	let pulls = 0;
	const body = new ReadableStream<Uint8Array>({
		pull(controller) {
			pulls += 1;
			controller.enqueue(new Uint8Array(1024).fill(0x20));
			if (pulls === 100) controller.close();
		},
	});
	const { deps: d } = deps({ "app.example.com": ["93.184.216.34"] }, () => new Response(body));
	assert.equal(
		await fetchClientMetadata("https://app.example.com/client", d),
		undefined,
		`at most 5 kilobytes are read, and the rest is an error (${cimd} section 10.11)`,
	);
	assert.ok(pulls < 20, `reading must stop at the limit, but ${pulls} chunks were pulled (${cimd} section 10.11)`);
});
