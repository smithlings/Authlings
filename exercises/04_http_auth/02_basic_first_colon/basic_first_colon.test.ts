import assert from "node:assert/strict";
import { test } from "node:test";
import { parseBasic } from "./basic_first_colon.ts";

export const shipped_failure = "everything after the first colon is the password";

function basic(userPass: string): string {
	return `Basic ${Buffer.from(userPass, "utf8").toString("base64")}`;
}

test("the RFC 7617 example decodes to Aladdin and open sesame", () => {
	assert.deepEqual(
		parseBasic("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
		{ userId: "Aladdin", password: "open sesame" },
		"the example credentials of RFC 7617 section 2",
	);
});

test("the RFC 7617 UTF-8 example keeps the pound sign", () => {
	assert.deepEqual(
		parseBasic("Basic dGVzdDoxMjPCow=="),
		{ userId: "test", password: "123\u00a3" },
		"the charset example of RFC 7617 section 2.1",
	);
});

test("a password keeps its colons", () => {
	assert.deepEqual(
		parseBasic(basic("ada:river:correct-horse-battery-staple")),
		{ userId: "ada", password: "river:correct-horse-battery-staple" },
		"everything after the first colon is the password (RFC 7617 section 2)",
	);
});

test("two passwords that differ after a colon stay different", () => {
	const first = parseBasic(basic("ada:river:alpha"));
	const second = parseBasic(basic("ada:river:omega"));
	assert.notDeepEqual(first, second, "everything after the first colon is the password, so these two must not collapse into one");
});

test("an empty password is still a password", () => {
	assert.deepEqual(parseBasic(basic("ada:")), { userId: "ada", password: "" }, "the text after the first colon may be empty");
});

test("credentials without a colon are refused", () => {
	assert.equal(parseBasic(basic("ada")), undefined, "user-pass needs a colon (RFC 7617 section 2)");
});

test("other schemes are not Basic", () => {
	assert.equal(parseBasic("Bearer QWxhZGRpbjpvcGVuIHNlc2FtZQ=="), undefined, "only the Basic scheme carries user-pass");
});

test("the scheme name is matched in any letter case", () => {
	assert.deepEqual(parseBasic("basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="), { userId: "Aladdin", password: "open sesame" }, "RFC 7617 section 2");
});
