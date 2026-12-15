// I AM NOT DONE

// A device polls the token endpoint while the user approves on their phone.
// Polling too fast loads the server, so it answers slow_down. RFC 8628
// section 3.5: on slow_down "the interval MUST be increased by 5 seconds for
// this and all subsequent requests". A client that waits longer once and then
// goes back to the old interval is told to slow down again, and again, until
// the server gives up on it.
//
//	interval += 5;  // the new interval, kept
//
// TODO:
//  1. On slow_down, add 5 seconds to interval for this wait and every wait
//     after it.
export type PollAnswer = "authorization_pending" | "slow_down" | "granted" | "expired_token" | "access_denied";

export interface PollOptions {
	/** Sends one token request. */
	request: () => Promise<PollAnswer>;
	/** The interval from the device authorization response, in seconds. */
	interval: number;
	sleep: (ms: number) => Promise<void>;
}

export async function pollForToken(options: PollOptions): Promise<"granted" | "expired_token" | "access_denied"> {
	const { interval } = options;
	for (;;) {
		await options.sleep(interval * 1000);
		const answer = await options.request();
		if (answer === "slow_down") {
			await options.sleep(5000);
			continue;
		}
		if (answer !== "authorization_pending") return answer;
	}
}
