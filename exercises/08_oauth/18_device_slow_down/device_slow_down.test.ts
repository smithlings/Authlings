import assert from "node:assert/strict";
import { test } from "node:test";
import { createClock } from "#kit/clock.ts";
import { type PollAnswer, pollForToken } from "./device_slow_down.ts";

export const shipped_failure = "all subsequent requests";

/**
 * An authorization server that is busier than it advertised: it wants 10
 * seconds between polls, and answers slow_down to a poll that comes sooner.
 * The user approves 60 seconds in, and the device code expires at 300.
 */
function scenario(): { run: () => Promise<{ result: string; early: number; finishedAt: number }> } {
	const clock = createClock(Date.UTC(2026, 11, 1));
	const start = clock.now();
	return {
		async run() {
			let last: number | undefined;
			let early = 0;
			const request = async (): Promise<PollAnswer> => {
				const at = clock.now() - start;
				const gap = last === undefined ? Number.POSITIVE_INFINITY : at - last;
				last = at;
				if (at >= 300_000) return "expired_token";
				if (gap < 10_000) {
					early++;
					return "slow_down";
				}
				return at >= 60_000 ? "granted" : "authorization_pending";
			};
			const result = await pollForToken({
				request,
				interval: 5,
				sleep: async (ms) => clock.advance(ms),
			});
			return { result, early, finishedAt: clock.now() - start };
		},
	};
}

test("a device that is approved gets its token", async () => {
	const { result } = await scenario().run();
	assert.equal(result, "granted");
});

test("a device that was told to slow down polls too early only once", async () => {
	const { early } = await scenario().run();
	assert.ok(
		early <= 1,
		`the device was told slow_down ${early} times: the interval must grow by 5 seconds for all subsequent requests (RFC 8628 section 3.5)`,
	);
});
