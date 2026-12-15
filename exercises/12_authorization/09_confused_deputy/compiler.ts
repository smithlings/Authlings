// I AM NOT DONE

// A deputy is a program that holds authority of its own and acts for a
// caller. When it opens a file the caller named using its own authority, the
// caller borrows that authority: Norm Hardy's compiler, licensed to write in
// its home directory SYSX, was asked to write debug output to (SYSX)BILL and
// overwrote the billing file. Hardy, "The Confused Deputy" (1988): "The
// fundamental problem is that the compiler runs with authority stemming from
// two sources." Use each source for its own purpose: the compiler's licence
// for its statistics, the caller's authority for whatever the caller names.
//
//	files.write(cachePath, bytes, service);   // the service's own file
//
// TODO:
//  1. Write the debug output with the caller's authority, not the compiler's.

export interface Principal {
	readonly name: string;
	readonly home: string;
	// Further homes this principal holds a licence for.
	readonly also?: readonly string[];
}

export class FileSystem {
	readonly #contents = new Map<string, string>();

	constructor(initial: Readonly<Record<string, string>>) {
		for (const [path, text] of Object.entries(initial)) {
			this.#contents.set(path, text);
		}
	}

	read(path: string): string | undefined {
		return this.#contents.get(path);
	}

	// The home-files licence: a principal writes anywhere under its home.
	write(path: string, text: string, authority: Principal): void {
		if (![authority.home, ...(authority.also ?? [])].some((home) => path.startsWith(`${home}/`))) {
			throw new Error(`${authority.name} may not write ${path}`);
		}
		this.#contents.set(path, text);
	}
}

export const compilerPrincipal: Principal = { name: "(SYSX)FORT", home: "sysx" };

export function compile(files: FileSystem, caller: Principal, source: string, debugPath: string): void {
	const statements = source.split("\n").filter((line) => line.trim() !== "").length;
	files.write("sysx/stat", `${caller.name} ${statements}\n`, compilerPrincipal);
	files.write(debugPath, `compiled ${statements} statements\n`, { ...compilerPrincipal, also: [caller.home] });
}
