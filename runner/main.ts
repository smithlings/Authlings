import { existsSync, statSync, watch as watchFiles } from "node:fs";
import { join, relative, resolve } from "node:path";
import { parseArgs, styleText } from "node:util";
import {
	check,
	checkAll,
	declaredFailure,
	exercises,
	isDone,
	MARKER,
	nameOf,
	type Result,
	ROOT,
	RunnerError,
	requireToolchain,
	type Tree,
	testDrift,
} from "./check.ts";

const usage = `usage: npm run <command> [-- <arguments>]
       node runner/main.ts [--root <dir>] <command> [<arguments>]

Commands:
  watch                          work through the exercises in order, re-checking on save
  list                           show done or todo for every exercise
  verify [<chapter>]             check every exercise once
  verify solutions [<chapter>]   check that every solution passes and has no marker
  verify shipped [<chapter>]     check that every exercise fails for the reason its test declares
  run <chapter>/<exercise>       check one exercise

<chapter> is the start of a chapter name: 07 and 07_jose both pick 07_jose.

Options:
  --root <dir>   read exercises/ and solutions/ from dir instead of this repo
  -h, --help     print this help

Exit status: 0 when every check passed, 1 when one failed, 2 for a usage
error, 3 when the runner could not run (for example, npm install was not run).

Examples:
  npm run watch
  npm run verify -- shipped 07_jose
`;

class UsageError extends Error {}

const colour = process.stdout.isTTY === true && process.stdout.hasColors();
const paint = (format: Parameters<typeof styleText>[0], text: string): string =>
	colour ? styleText(format, text, { validateStream: false }) : text;

function report(base: string, r: Result): void {
	const name = nameOf(base, r.dir);
	if (r.failed === "types") {
		console.log(paint("red", `fail ${name} does not type-check:\n`));
		console.log(r.output);
	} else if (r.failed === "tests") {
		console.log(paint("red", `fail ${name} type-checks, but a test failed:\n`));
		console.log(r.output);
	} else if (r.pending) {
		console.log(paint("green", `ok   ${name} type-checks and passes its tests.`));
		console.log(paint("yellow", `     Delete the "${MARKER}" line to move on.`));
	} else {
		console.log(paint("green", `ok   ${name}`));
	}
}

async function watch(base: string): Promise<boolean> {
	const dirs = await exercises(base, "exercises");
	if (dirs.length === 0) {
		console.log("No exercises in exercises/.");
		return true;
	}
	let current = 0;
	let running = false;
	let again = false;

	const tick = async (): Promise<void> => {
		if (running) {
			again = true;
			return;
		}
		running = true;
		let result: Result | undefined;
		while (current < dirs.length) {
			result = await check(dirs[current]!, colour);
			if (!isDone(result)) break;
			current++;
		}
		console.clear();
		if (current === dirs.length) {
			console.log(paint(["green", "bold"], `All ${dirs.length} exercises done.`));
			process.exit(0);
		}
		console.log(paint("dim", `${current}/${dirs.length} done. Edit ${relative(process.cwd(), dirs[current]!)}/\n`));
		report(base, result!);
		console.log(paint("dim", "\nWatching for changes. Ctrl+C to quit."));
		running = false;
		if (again) {
			again = false;
			await tick();
		}
	};

	await tick();
	let timer: NodeJS.Timeout | undefined;
	watchFiles(join(base, "exercises"), { recursive: true }, () => {
		clearTimeout(timer);
		timer = setTimeout(() => void tick(), 150);
	});
	return new Promise<boolean>(() => {});
}

async function list(base: string): Promise<boolean> {
	const results = await checkAll(await exercises(base, "exercises"), colour);
	for (const r of results) {
		const status = isDone(r) ? paint("green", "done") : paint("yellow", "todo");
		console.log(`${status}  ${nameOf(base, r.dir)}`);
	}
	console.log(`\n${results.filter(isDone).length}/${results.length} done`);
	return true;
}

/** The exercises to check. A chapter that matches nothing is a typo, so it is a usage error. */
async function select(base: string, tree: Tree, chapter: string | undefined): Promise<string[]> {
	const dirs = await exercises(base, tree, chapter);
	if (chapter !== undefined && dirs.length === 0) throw new UsageError(`no chapter in ${tree}/ starts with "${chapter}"`);
	return dirs;
}

/** Exercises must be done; solutions must pass and carry no marker. */
async function verify(base: string, tree: Tree, chapter: string | undefined): Promise<boolean> {
	const dirs = await select(base, tree, chapter);
	if (dirs.length === 0) {
		console.log(`No exercises in ${tree}/.`);
		return true;
	}
	const results = await checkAll(dirs, colour);
	const bad = results.filter((r) => !isDone(r));
	for (const r of bad) report(base, r);
	console.log(
		bad.length === 0
			? paint("green", `All ${results.length} in ${tree}/ pass.`)
			: paint("red", `${bad.length} of ${results.length} in ${tree}/ are not done.`),
	);
	return bad.length === 0;
}

/**
 * Every shipped exercise must fail, keep its marker, declare shipped_failure
 * in its test file, fail first with a message containing that text, and have
 * the same test files as its solution.
 */
async function verifyShipped(base: string, chapter: string | undefined): Promise<boolean> {
	const dirs = await select(base, "exercises", chapter);
	if (dirs.length === 0) {
		console.log("No exercises in exercises/.");
		return true;
	}
	const results = await checkAll(dirs, colour);
	let broken = 0;
	for (const r of results) {
		const name = nameOf(base, r.dir);
		const problems: string[] = [];
		const declared = await declaredFailure(r.dir);
		if (r.failed === undefined) problems.push("passes as shipped");
		if (!r.pending) problems.push(`has no "${MARKER}" line`);
		if (!declared.ok) problems.push(declared.problem);
		else if (r.firstFailure !== undefined && !r.firstFailure.message.includes(declared.value)) {
			problems.push(
				[
					`fails for another reason than the one its test declares`,
					`  declared: ${JSON.stringify(declared.value)}`,
					`  first failure (${r.firstFailure.where}): ${JSON.stringify(r.firstFailure.message)}`,
				].join("\n     "),
			);
		}
		problems.push(...(await testDrift(r.dir, join(base, "solutions", name))));
		if (problems.length === 0) {
			console.log(`${paint("green", "ok")}   ${name} fails on ${r.failed} with ${JSON.stringify(declared.ok ? declared.value : "")}`);
		} else {
			broken++;
			console.log(paint("red", `bug  ${name}: ${problems.join("\n     ")}`));
		}
	}
	console.log(
		broken === 0
			? paint("green", `All ${results.length} fail as shipped, each for its declared reason.`)
			: paint("red", `${broken} of ${results.length} exercises are broken as shipped.`),
	);
	return broken === 0;
}

async function runOne(base: string, name: string | undefined): Promise<boolean> {
	if (name === undefined) throw new UsageError("run needs an exercise name, such as 07_jose/05_refuse_alg_none");
	const wanted = name.replace(/\/$/, "");
	const dir = (await exercises(base, "exercises")).find((d) => nameOf(base, d) === wanted);
	if (dir === undefined) throw new UsageError(`no exercise named ${name}. npm run list shows the names.`);
	const r = await check(dir, colour);
	report(base, r);
	return isDone(r);
}

async function main(argv: string[]): Promise<boolean> {
	const { values, positionals } = parseArgs({
		args: argv,
		allowPositionals: true,
		options: { root: { type: "string" }, help: { type: "boolean", short: "h" } },
	});
	if (values.help === true || positionals.length === 0) {
		process.stdout.write(usage);
		return true;
	}
	const base = values.root === undefined ? ROOT : resolve(values.root);
	if (!existsSync(base) || !statSync(base).isDirectory()) throw new UsageError(`--root ${values.root} is not a directory`);
	const [command, ...args] = positionals;
	const expect = (max: number): void => {
		if (args.length > max) throw new UsageError(`too many arguments for ${command}: ${args.join(" ")}`);
	};
	requireToolchain();
	switch (command) {
		case "watch":
			expect(0);
			return watch(base);
		case "list":
			expect(0);
			return list(base);
		case "verify": {
			const [first, second] = args;
			if (first === "solutions" || first === "shipped") {
				expect(2);
				return first === "solutions" ? verify(base, "solutions", second) : verifyShipped(base, second);
			}
			expect(1);
			return verify(base, "exercises", first);
		}
		case "run":
			expect(1);
			return runOne(base, args[0]);
		default:
			throw new UsageError(`unknown command ${command}`);
	}
}

try {
	process.exitCode = (await main(process.argv.slice(2))) ? 0 : 1;
} catch (err) {
	if (err instanceof UsageError || (Error.isError(err) && "code" in err && String(err.code).startsWith("ERR_PARSE_ARGS"))) {
		process.stderr.write(`authlings: ${err.message}\n\n${usage}`);
		process.exitCode = 2;
	} else if (err instanceof RunnerError) {
		process.stderr.write(`authlings: ${err.message}\n`);
		process.exitCode = 3;
	} else {
		process.stderr.write(
			`authlings: the runner failed. This is a bug in runner/, not in your exercise.\n${Error.isError(err) ? err.stack : String(err)}\n`,
		);
		process.exitCode = 3;
	}
}
