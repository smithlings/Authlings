// Lists every member name in a JSON text with the object it belongs to, so
// the exercise can see the duplicates JSON.parse hides. Objects are numbered
// in the order their "{" appears. Names come back decoded: "roles" is
// listed as "roles". The text must already have passed JSON.parse.

export interface Member {
	readonly object: number;
	readonly name: string;
}

type Open = { readonly id: number; expectingName: boolean } | "array";

function stringEnd(text: string, start: number): number {
	let i = start + 1;
	while (text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
	return i + 1;
}

export function memberNames(text: string): Member[] {
	const members: Member[] = [];
	const open: Open[] = [];
	let objects = 0;
	let i = 0;
	while (i < text.length) {
		const c = text[i];
		const top = open.at(-1);
		if (c === '"') {
			const end = stringEnd(text, i);
			if (top !== undefined && top !== "array" && top.expectingName) {
				members.push({ object: top.id, name: JSON.parse(text.slice(i, end)) as string });
				top.expectingName = false;
			}
			i = end;
			continue;
		}
		if (c === "{") open.push({ id: objects++, expectingName: true });
		else if (c === "[") open.push("array");
		else if (c === "}" || c === "]") open.pop();
		else if (c === "," && top !== undefined && top !== "array") top.expectingName = true;
		i++;
	}
	return members;
}
