#!/usr/bin/env bash
# Tag a release: ./release.sh v0.1.0
#
# The package is private and never published, so the version in
# package.json only labels the tag. This refuses a dirty tree, lints, runs
# the runner and kit tests, checks both trees, bumps the version,
# regenerates CHANGELOG.md with git-cliff, commits both, and writes an
# annotated tag whose message is that version's changelog. It does not push.
set -euo pipefail

version="${1:-}"
if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	echo "usage: ./release.sh vMAJOR.MINOR.PATCH" >&2
	exit 2
fi
if [[ -n "$(git status --porcelain)" ]]; then
	echo "release: working tree is dirty" >&2
	exit 1
fi
if git rev-parse --quiet --verify "refs/tags/$version" >/dev/null; then
	echo "release: tag $version already exists" >&2
	exit 1
fi

npx biome ci
npm run typecheck
npm test
node runner/main.ts verify solutions
node runner/main.ts verify shipped

npm version "${version#v}" --no-git-tag-version
git cliff --tag "$version" --output CHANGELOG.md
git add package.json package-lock.json CHANGELOG.md
git commit --message "chore(release): prepare for $version"
git tag --annotate "$version" --message "$(git cliff --tag "$version" --unreleased --strip all)"

echo "Tagged $version. Push with: git push --follow-tags"
