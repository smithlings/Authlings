import assert from "node:assert/strict";
import crypto from "node:crypto";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { type ApiKey, createVaultApi } from "./error_hygiene.ts";

export const shipped_failure = "every refused token gets the same response";

// The marker is attacker-chosen text inside each token. It must not come back.
const marker = "MARKER-a1b2c3d4e5f6";
const clock = createClock(1_800_000_000_000);

function sha256(text: string): Buffer {
	return crypto.createHash("sha256").update(text).digest();
}

const keys = new Map<string, ApiKey>([
	["key-ada", { user: "ada", secretSha256: sha256("ada-real-secret"), expiresAt: clock.now() + 3_600_000, revoked: false }],
	["key-old", { user: "grace", secretSha256: sha256(marker), expiresAt: clock.now() - 1, revoked: false }],
	["key-revoked", { user: "linus", secretSha256: sha256(marker), expiresAt: clock.now() + 3_600_000, revoked: true }],
]);

const refused = {
	"unknown-key": `ghost-key.${marker}`,
	"bad-secret": `key-ada.${marker}`,
	expired: `key-old.${marker}`,
	revoked: `key-revoked.${marker}`,
};

function ask(token: string, log: (line: string) => void = () => {}): Promise<Response> {
	const api = createVaultApi(keys, clock.now, log);
	return api(new Request("https://vault.example.com/secrets", { headers: { Authorization: `Bearer ${token}` } }));
}

async function snapshot(response: Response): Promise<string> {
	return JSON.stringify([response.status, response.headers.get("WWW-Authenticate"), await response.text()]);
}

test("every refused token gets the same response", async () => {
	const seen = new Map<string, string>();
	for (const [reason, token] of Object.entries(refused)) {
		seen.set(reason, await snapshot(await ask(token)));
	}
	assert.equal(
		new Set(seen.values()).size,
		1,
		`every refused token gets the same response, or the differences are an oracle (CWE-204): ${JSON.stringify([...seen])}`,
	);
	assert.match([...seen.values()][0] ?? "", /^\[401,/, "a refused token gets 401 (RFC 6750 section 3.1)");
});

test("the response never echoes the token", async () => {
	for (const [reason, token] of Object.entries(refused)) {
		const text = await snapshot(await ask(token));
		assert.ok(!text.includes(marker), `${reason}: the response must not reflect attacker input (CWE-209)`);
	}
});

test("the server log gets the reason for each refusal, without the token", async () => {
	for (const [reason, token] of Object.entries(refused)) {
		const lines: string[] = [];
		await ask(token, (line) => lines.push(line));
		assert.equal(lines.length, 1, `${reason}: one log line per refusal`);
		assert.ok(lines[0]?.includes(reason), `${reason}: the detail belongs in the server log`);
		assert.ok(!lines[0]?.includes(marker), `${reason}: the log must not hold the token either (CWE-532)`);
	}
});

test("a valid key gets the secrets", async () => {
	const response = await ask("key-ada.ada-real-secret");
	assert.equal(response.status, 200, "a valid key is accepted");
	assert.deepEqual(await response.json(), { secrets: ["db-password-rotation"], user: "ada" });
});
