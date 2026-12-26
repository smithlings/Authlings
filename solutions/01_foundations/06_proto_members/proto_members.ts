// JSON.parse turns a "__proto__" member into an ordinary own property. A
// deep merge that copies it with target[key] does not find a property of
// that name: target.__proto__ is Object.prototype, so the merge writes the
// attacker's isAdmin into the prototype of every object in the process.
// "constructor" reaches the same place through constructor.prototype, which
// is how lodash's defaultsDeep was polluted (CVE-2019-10744).
//
// JSON allows any string as a member name (RFC 8259 section 4: "A name is a
// string"), so no parser refuses these for you. Check the parsed keys:
// an escaped spelling of the name in the raw text is the same key.
//
//	const reserved = new Set(["admin", "root"]); reserved.has(username);
//
// TODO:
//  1. Refuse the member names "__proto__", "constructor" and "prototype" at
//     any depth of the patch.
export type Settings = Record<string, unknown>;

const PROTOTYPE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const isObject = (value: unknown): value is Settings => typeof value === "object" && value !== null && !Array.isArray(value);

function merge(target: Settings, patch: Settings): void {
	for (const key of Object.keys(patch)) {
		if (PROTOTYPE_KEYS.has(key)) throw new Error(`the member name ${key} can reach Object.prototype and is refused`);
		const value = patch[key];
		const current = target[key];
		if (isObject(value) && isObject(current)) {
			merge(current, value);
		} else if (isObject(value)) {
			const fresh: Settings = {};
			merge(fresh, value);
			target[key] = fresh;
		} else {
			target[key] = value;
		}
	}
}

// Applies a user's settings patch, such as {"notifications":{"email":false}}.
export function applySettingsPatch(settings: Settings, patchText: string): Settings {
	const patch: unknown = JSON.parse(patchText);
	if (!isObject(patch)) throw new Error("a settings patch must be a JSON object");
	merge(settings, patch);
	return settings;
}
