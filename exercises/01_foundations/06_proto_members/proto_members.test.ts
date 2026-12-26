import assert from "node:assert/strict";
import { test } from "node:test";
import { applySettingsPatch, type Settings } from "./proto_members.ts";

export const shipped_failure = "a __proto__ member must be refused";

const prototype = Object.prototype as Settings;

// Runs a patch and removes anything it left on Object.prototype, so one
// test's pollution cannot leak into the next.
function attempt(patch: string): { threw: boolean; polluted: boolean } {
	let threw = false;
	try {
		applySettingsPatch({ theme: "dark" }, patch);
	} catch {
		threw = true;
	}
	const polluted = Object.hasOwn(prototype, "isAdmin");
	delete prototype.isAdmin;
	return { threw, polluted };
}

test("a patch with a __proto__ member is refused and pollutes nothing", () => {
	const { threw, polluted } = attempt('{"__proto__":{"isAdmin":true}}');
	assert.equal(threw, true, "a __proto__ member must be refused: merging it wrote isAdmin onto Object.prototype (CVE-2019-10744)");
	assert.equal(polluted, false, "the patch wrote isAdmin onto Object.prototype, so every object now has it (CVE-2019-10744)");
});

test("an escaped __proto__ is the same key and is refused", () => {
	const { threw, polluted } = attempt('{"notifications":{"\\u005f_proto__":{"isAdmin":true}}}');
	assert.equal(polluted, false, "a nested, escaped __proto__ must not reach Object.prototype (RFC 8259 section 7)");
	assert.equal(threw, true, '"\\u005f_proto__" decodes to __proto__; check parsed keys, not the raw text');
});

test("constructor and prototype members are refused", () => {
	assert.equal(
		attempt('{"constructor":{"prototype":{"isAdmin":true}}}').threw,
		true,
		"constructor.prototype is the path CVE-2019-10744 used",
	);
	assert.equal(attempt('{"profile":{"prototype":{"isAdmin":true}}}').threw, true, "a prototype member is refused at any depth");
});

test("an ordinary patch merges into the settings", () => {
	const settings: Settings = { theme: "dark", notifications: { email: true, sms: false } };
	applySettingsPatch(settings, '{"notifications":{"email":false},"language":"en"}');
	assert.deepEqual(settings, { theme: "dark", notifications: { email: false, sms: false }, language: "en" });
	assert.equal(Object.hasOwn(prototype, "isAdmin"), false);
});
