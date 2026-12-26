// I AM NOT DONE

// Relationship-based access control stores facts as relation tuples
// (`doc:roadmap#owner@alice`, `group:eng#member@bob`) and derives the rest
// with userset rewrites written once per relation. Inheritance must run one
// way: owners edit, editors view, a parent folder's viewers view. Put a
// rewrite under the wrong relation and folder viewers can edit every
// document in it. Zanzibar (USENIX ATC 2019) section 2.3.1, Figure 1: "All
// owners are editors, and all editors are viewers. Further, viewers of the
// parent folder are also viewers of the document."
//
//	commenter: [{ kind: "this" }, { kind: "computed", relation: "editor" }],
//
// TODO:
//  1. Move the tuple_to_userset child (parent -> viewer) from editor to
//     viewer, so a folder viewer views the document and nothing more.

// A user is a plain id or a userset "namespace:id#relation".
export type Tuple = `${string}:${string}#${string}@${string}`;

export type Rewrite =
	| { readonly kind: "this" }
	| { readonly kind: "computed"; readonly relation: string }
	| { readonly kind: "tupleToUserset"; readonly tupleset: string; readonly relation: string };

export const docConfig: Readonly<Record<string, readonly Rewrite[]>> = {
	owner: [{ kind: "this" }],
	editor: [{ kind: "this" }, { kind: "computed", relation: "owner" }, { kind: "tupleToUserset", tupleset: "parent", relation: "viewer" }],
	viewer: [{ kind: "this" }, { kind: "computed", relation: "editor" }],
};

const configs: Readonly<Record<string, Readonly<Record<string, readonly Rewrite[]>>>> = {
	doc: docConfig,
	folder: { viewer: [{ kind: "this" }] },
	group: { member: [{ kind: "this" }] },
};

function usersOf(tuples: ReadonlySet<Tuple>, object: string, relation: string): string[] {
	const prefix = `${object}#${relation}@`;
	return [...tuples].filter((t) => t.startsWith(prefix)).map((t) => t.slice(prefix.length));
}

export function check(tuples: ReadonlySet<Tuple>, object: string, relation: string, user: string, depth = 0): boolean {
	if (depth > 16) {
		return false;
	}
	const namespace = object.slice(0, object.indexOf(":"));
	const rewrites = configs[namespace]?.[relation] ?? [];
	return rewrites.some((rewrite) => {
		switch (rewrite.kind) {
			case "this":
				return usersOf(tuples, object, relation).some((entry) => {
					const hash = entry.indexOf("#");
					return hash === -1 ? entry === user : check(tuples, entry.slice(0, hash), entry.slice(hash + 1), user, depth + 1);
				});
			case "computed":
				return check(tuples, object, rewrite.relation, user, depth + 1);
			case "tupleToUserset":
				return usersOf(tuples, object, rewrite.tupleset).some((parent) =>
					check(tuples, parent.split("#")[0] ?? "", rewrite.relation, user, depth + 1),
				);
			default:
				return false;
		}
	});
}
