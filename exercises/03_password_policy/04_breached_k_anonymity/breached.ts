// I AM NOT DONE

// A password found in a breach is on every attacker's list, so a verifier asks
// a breach service. Sending the password, or its full hash, tells the service
// (and its logs) the secret. The Pwned Passwords range API takes only the
// first 5 hex characters of the SHA-1 and returns every suffix with that
// prefix, so the match happens locally (k-anonymity). Have I Been Pwned API
// v3: "GET https://api.pwnedpasswords.com/range/{first 5 SHA-1 chars}", and
// with "Add-Padding: true" the padded entries "always have a password count of 0".
//
//	"5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8".slice(5); // the suffix, kept here
//
// TODO:
//  1. Ask for /range/ followed by the 5-character prefix only, not the hash.

import { createHash } from "node:crypto";

export type Service = (request: Request) => Promise<Response>;

const BASE = "https://breach-range.example.org";

/** How many times the password appears in the breach corpus, 0 if never. */
export async function breachCount(password: string, service: Service): Promise<number> {
	const hash = createHash("sha1").update(password.normalize("NFC"), "utf8").digest("hex").toUpperCase();
	const suffix = hash.slice(5);
	const request = new Request(new URL(`/range/${hash}`, BASE), { headers: { "Add-Padding": "true" } });
	const response = await service(request);
	if (!response.ok) throw new Error(`the breach service answered ${response.status}`);
	for (const line of (await response.text()).split("\r\n")) {
		const [candidate, count] = line.split(":");
		if (candidate === suffix && Number(count) > 0) return Number(count);
	}
	return 0;
}
