# Terminal guard engine — interaction spec

The branch contract of [`engine.mts`](./engine.mts), the engine both terminal-guard adapters import. The policy it implements is [docs/agents/process/terminal-policy/engine.md](../../docs/agents/process/terminal-policy/engine.md); this spec states each function's branches as condition, decision, dependency call, and outcome. Every function except `readAllowlistFile`, `readSettingsFile`, `isEntry`, and `readStdin` is pure: the allowlist, the worktree root, the role value, the receipts, and the command are handed in.

## `isPlainObject(value)`

- **`value` is a non-null object that is not an array.** Outcome: `true`.
- **Anything else.** Outcome: `false`.

## `parseRecord(raw)`

- **`raw` is a JSON object that is not an array.** Outcome: that object.
- **Anything else, invalid JSON included.** Outcome: `null`.

## `expandEntries(entries, toolchains)`

`toolchains` maps each language to its binding: each check category to a list of command prefixes.

- **An entry, trimmed, begins with `@`.** Outcome: in its place, every prefix any binding lists under the category after `@`, in binding order; nothing where no binding lists it.
- **Any other entry.** Outcome: the entry as given.

## `parseAllowlist(text)`

- **`text` is not a JSON object, or its `allow` is not an array of strings.** Dependency call: `parseRecord`. Outcome: `null`.
- **The object has an own `toolchains` that is not an object whose every value is an object whose every value is an array of strings.** Outcome: `null`.
- **The object has an own `root` that is not an array of strings.** Outcome: `null`.
- **The object has an own `roles` that is not an object whose every value is an array of strings.** Outcome: `null`.
- **The object has an own `receipts` that is not an object whose every value is a string.** Outcome: `null`.
- **The object has an own `paths` that is not an object whose every value is an array of strings.** Outcome: `null`.
- **The object has an own `locked` that is not an array of strings.** Outcome: `null`.
- **Otherwise.** Dependency call: `expandEntries` over the `toolchains` (none where it has no own `toolchains`). Outcome: the allowlist, with its `allow`, its `locked` (none where it has no own `locked`), its `root` (none where it has no own `root`), and each role's entries in `roles` (none where it has no own `roles`) expanded; each `receipts` key expanded, each prefix it yields mapped to that key's file (none where it has no own `receipts`); and its `paths` as given (none where it has no own `paths`).

## `parseWorktreeRoot(text)`

- **`text` is a JSON object whose own `worktreeRoot` is a non-blank string.** Dependency call: `parseRecord`. Outcome: that string, trimmed, with `\` made `/` and one trailing `/` removed.
- **Anything else.** Outcome: `null`.

## `roleOf(value)`

`value` is the role value an adapter reads by its tool's mechanism ([Environment contract](../scope-guard/README.md#environment-contract)).

- **`value` is not a string, or is blank.** Outcome: `null`. The run carries no role.
- **Otherwise.** Outcome: `value`, trimmed.

## `entriesFor(allowlist, role)`

- **`role` is not `null`: a dispatched run.** Outcome: the `allow` entries, then the entries `roles` names for `role` where it has an own key for it, else the `allow` entries alone.
- **`role` is `null`: the root session, where the orchestrator runs.** Outcome: the `allow` entries, then the `root` entries.

## `withoutReceipt(command, receipts, worktreeRoot)`

`receipts` maps each command prefix that takes a receipt to its receipt file. A receipt suffix is ` 2>&1 | Tee-Object <file>` or ` 2>&1 | tee <file>` ending the command ([terminal-policy](../../docs/agents/process/terminal-policy/receipts.md)).

- **`command`, trimmed, ends with a receipt suffix; the text before the suffix equals a `receipts` prefix, trimmed and non-empty, or begins with it followed by a space; and `<file>` is the receipt file of the longest such prefix or, where `worktreeRoot` is not `null`, that file beneath `<worktreeRoot>/<name>/`, with `\` made `/` and `<name>` one non-empty segment other than `..`.** Outcome: the text before the suffix.
- **Otherwise.** Outcome: `command`, trimmed, with any suffix it holds left in place.

## `withoutLocation(command, worktreeRoot)`

- **`worktreeRoot` is not `null`, and `command`, trimmed, begins with `git -C `, then a path that, with `\` made `/` and one trailing `/` removed, is `<worktreeRoot>/<name>` with `<name>` one non-empty segment other than `..`, then a space.** Outcome: `git ` followed by the text after that space.
- **Otherwise.** Outcome: `command`, trimmed.

## `matches(command, entries)`

- **`command`, trimmed, is empty.** Outcome: `false`.
- **`command` holds a composition metacharacter: `;` `&` `|` `<` `>` `` ` `` `$` `(` `)`, a newline, or a carriage return.** Outcome: `false`.
- **An entry, trimmed, is non-empty and equals the trimmed command, or is followed in it by a space.** Outcome: `true`.
- **No entry matches.** Outcome: `false`.

## `matchesPath(command, paths)`

`paths` maps a command word to the folders its operands must lie beneath.

- **`command`, trimmed, is empty or holds a composition metacharacter.** Outcome: `false`.
- **Its first word is not a key of `paths`, or it has no operand.** Outcome: `false`.
- **An operand begins with `-`.** Outcome: `false`.
- **An operand, with one pair of matching surrounding quotes removed, `\` made `/`, and each leading `./` removed, is empty, begins with `/`, `~`, or a drive letter and `:`, or holds a `..` segment.** Outcome: `false`.
- **Every operand so normalized begins with one of the key's folders, with a trailing `/`, and is longer than it.** Outcome: `true`.
- **Otherwise.** Outcome: `false`.

## `rewritesLockfile(command, locked, worktreeRoot)`

`locked` lists the command prefixes that can rewrite a lockfile. The command's own words are those before its first `--` word.

- **`matches` does not admit `command` under `locked`.** Outcome: `false`.
- **Its own words hold `--locked`.** Outcome: `false`.
- **`worktreeRoot` is not `null`, and its own words hold `--manifest-path <file>` or `--manifest-path=<file>`, where `<file>`, unquoted and with `\` made `/`, relative or absolute, holds no `..` segment and lies beneath `<worktreeRoot>/<name>/`.** Outcome: `false`.
- **Otherwise.** Outcome: `true`.

## `decide(allowlist, worktreeRoot, role, command)`

- **`allowlist` is `null`.** Outcome: `false`.
- **`role` is `null` or `run-git`, and `matchesPath` admits `command` under the allowlist's `paths`.** Outcome: `true`.
- **`rewritesLockfile` holds for the command, with its admitted receipt suffix removed, under the allowlist's `locked`.** Dependency call: `withoutReceipt`. Outcome: `false`.
- **Otherwise.** Dependency calls: `withoutReceipt` over the allowlist's `receipts` and `worktreeRoot`, `withoutLocation`, `entriesFor`, then `matches`. Outcome: whether the command, with its admitted receipt suffix and worktree location removed, matches the entries admitted for the session.

## `readAllowlistFile()`

Reads `allowlist.json` beside the engine; returns its text, or `null` when it cannot be read.

## `readSettingsFile()`

Reads `.agent/orchestrate/settings.json`, beside the engine's `.agent` folder; returns its text, or `null` when it cannot be read.

## `isEntry(meta)`

- **`meta.main` is a boolean.** Outcome: it.
- **Otherwise.** Outcome: whether `meta.url` is the file URL of the entry script, `process.argv[1]` resolved.

## `readStdin()`

- **Standard input reads to its end.** Outcome: its text, as UTF-8.
- **Reading fails.** Outcome: `""`, which every adapter's `evaluate` reads as no command, and denies.
