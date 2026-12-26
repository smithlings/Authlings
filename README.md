# authlings

Small pieces of broken auth code that you fix one at a time. Each one breaks a rule from a
standard, names the RFC section and the attack, and is checked by tests that send that attack.

You need git and Node 26 or later.

```
git clone https://github.com/smithlings/authlings && cd authlings
npm install && npm run watch
```

`watch` opens the first unfinished exercise and re-checks it every time you save. When it
passes, delete the `// I AM NOT DONE` line to move on. The answers are in `solutions/`.

## Before you use it

- Nothing in `exercises/` or `solutions/` is for production. Each chapter README names the
  library to use instead.
- Your editor reports errors under `exercises/`. Those are the exercises.
- Untested on Windows.

## Guides

- [Why I made this](guides/about.md), what is not included, and where LLMs helped
- [Chapters](guides/chapters.md)
- [Working through an exercise](guides/usage.md): commands, kinds of exercise, reading a spec
- [Spec status](guides/spec-status.md)
- [Writing an exercise](guides/writing-exercises.md) and
  [the latest chapter](guides/latest.md), for contributors
- [Credits and sources](CREDITS.md)

## Licence

MIT. See [LICENSE](LICENSE).

## Lore

The name and the format come from [rustlings](https://github.com/rust-lang/rustlings).
Made this because I realized most people are not ready to build auth properly.
