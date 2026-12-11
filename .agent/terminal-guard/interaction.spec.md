# Terminal guard engine — interaction spec

The branch contract of [`engine.mts`](./engine.mts), the engine both terminal-guard adapters import. The policy it implements is [docs/agents/terminal-policy.md](../../docs/agents/terminal-policy.md), "The engine"; this spec states each function's branches as condition, decision, dependency call, and outcome. Every function except `readAllowlistFile`, `isEntry`, and `readStdin` is pure: the allowlist, the role value, and the command are handed in.

## `isPlainObject(value)`

- **`value` is a non-null object that is not an array.** Outcome: `true`.
- **Anything else.** Outcome: `false`.

## `parseRecord(raw)`

- **`raw` is a JSON object that is not an array.** Outcome: that object.
- **Anything else, invalid JSON included.** Outcome: `null`.

## `parseAllowlist(text)`

- **`text` is not a JSON object, or its `allow` is not an array of strings.** Dependency call: `parseRecord`. Outcome: `null`.
- **The object has no own `root`.** Outcome: the allowlist, with its `allow` and no root entries.
- **`root` is not an array of strings.** Outcome: `null`.
- **Otherwise.** Outcome: the allowlist, with its `allow` and `root` as given.

## `roleOf(value)`

`value` is the role value an adapter reads by its tool's mechanism ([Environment contract](../scope-guard/README.md#environment-contract)).

- **`value` is not a string, or is blank.** Outcome: `null`. The run carries no role.
- **Otherwise.** Outcome: `value`, trimmed.

## `entriesFor(allowlist, role)`

- **`role` is not `null`: a dispatched run.** Outcome: the `allow` entries.
- **`role` is `null`: the root session, where the orchestrator runs.** Outcome: the `allow` entries, then the `root` entries.

## `matches(command, entries)`

- **`command`, trimmed, is empty.** Outcome: `false`.
- **`command` holds a composition metacharacter: `;` `&` `|` `<` `>` `` ` `` `$` `(` `)`, a newline, or a carriage return.** Outcome: `false`.
- **An entry, trimmed, is non-empty and equals the trimmed command, or is followed in it by a space.** Outcome: `true`.
- **No entry matches.** Outcome: `false`.

## `decide(allowlist, role, command)`

- **`allowlist` is `null`.** Outcome: `false`.
- **Otherwise.** Dependency calls: `entriesFor`, then `matches`. Outcome: whether the command matches the entries admitted for the session.

## `readAllowlistFile()`

Reads `allowlist.json` beside the engine; returns its text, or `null` when it cannot be read.

## `isEntry(meta)`

- **`meta.main` is a boolean.** Outcome: it.
- **Otherwise.** Outcome: whether `meta.url` is the file URL of the entry script, `process.argv[1]` resolved.

## `readStdin()`

- **Standard input reads to its end.** Outcome: its text, as UTF-8.
- **Reading fails.** Outcome: `""`, which every adapter's `evaluate` reads as no command, and denies.
