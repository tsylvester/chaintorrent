# Terminal guard engine — interaction spec

The branch contract of [`engine.mts`](./engine.mts), the engine both terminal-guard adapters import. The policy it implements is [docs/agents/process/terminal-policy/engine.md](../../docs/agents/process/terminal-policy/engine.md); this spec states each function's branches as condition, decision, dependency call, and outcome. Every function except `readAllowlistFile`, `readSettingsFile`, `isEntry`, and `readStdin` is pure: the allowlist, the worktree root, the role value, the receipts, and the command are handed in.

## `isPlainObject(value)`

- **`value` is a non-null object that is not an array.** Outcome: `true`.
- **Anything else.** Outcome: `false`.

## `parseRecord(raw)`

- **`raw` is a JSON object that is not an array.** Outcome: that object.
- **Anything else, invalid JSON included.** Outcome: `null`.

## `parseAllowlist(text)`

- **`text` is not a JSON object, or its `allow` is not an array of strings.** Dependency call: `parseRecord`. Outcome: `null`.
- **The object has an own `root` that is not an array of strings.** Outcome: `null`.
- **The object has an own `receipts` that is not an object whose every value is a string.** Outcome: `null`.
- **Otherwise.** Outcome: the allowlist, with its `allow` as given, its `root` as given or no root entries where it has no own `root`, and its `receipts` as given or no receipts where it has no own `receipts`.

## `parseWorktreeRoot(text)`

- **`text` is a JSON object whose own `worktreeRoot` is a non-blank string.** Dependency call: `parseRecord`. Outcome: that string, trimmed, with `\` made `/` and one trailing `/` removed.
- **Anything else.** Outcome: `null`.

## `roleOf(value)`

`value` is the role value an adapter reads by its tool's mechanism ([Environment contract](../scope-guard/README.md#environment-contract)).

- **`value` is not a string, or is blank.** Outcome: `null`. The run carries no role.
- **Otherwise.** Outcome: `value`, trimmed.

## `entriesFor(allowlist, role)`

- **`role` is not `null`: a dispatched run.** Outcome: the `allow` entries.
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

## `decide(allowlist, worktreeRoot, role, command)`

- **`allowlist` is `null`.** Outcome: `false`.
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
