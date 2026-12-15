import assert from "node:assert/strict";
import { test } from "node:test";
import { start } from "../fixtures/tokens.ts";
import { containsCardNumber, luhnValid } from "./card_scanner_snowflake.ts";

export const shipped_failure = "a Snowflake user ID is not a card number";

const discordEpoch = 1_420_070_400_000;

/** The Snowflake layout: milliseconds since the Discord epoch, then 22 bits of worker, process and increment. */
function snowflake(index: number): string {
	return ((BigInt(start + index * 86_400_000 - discordEpoch) << 22n) | BigInt(index % 4096)).toString();
}

test("a Snowflake user ID is not a card number", () => {
	const ids = Array.from({ length: 1000 }, (_, index) => snowflake(index));
	const passingLuhn = ids.filter(luhnValid).length;
	assert.ok(passingLuhn > 50, `about one ID in ten passes the Luhn check by chance, and ${passingLuhn} of 1000 do here`);
	const refused = ids.filter((id) => containsCardNumber({ sub: id }));
	assert.deepEqual(
		refused,
		[],
		"a Snowflake user ID is not a card number: Luhn alone refuses about one user in ten, so the prefix and length must match a brand too",
	);
});

test("card numbers are found, plain or written with spaces and hyphens", () => {
	for (const number of [
		"4242424242424242",
		"4242 4242 4242 4242",
		"5555-5555-5555-4444",
		"2223003122003222",
		"378282246310005",
		"4222222222222",
	]) {
		assert.equal(containsCardNumber({ note: number }), true, `${number} is a card number and must not travel in a readable payload`);
	}
});

test("digit strings that fail Luhn, or have the wrong length for their prefix, are not card numbers", () => {
	for (const text of ["4242424242424241", "378282246310006", "37828224631000", "55555555555544", "2221"]) {
		assert.equal(containsCardNumber({ note: text }), false, `${text} is not a card number`);
	}
});
