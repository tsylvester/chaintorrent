# Cursor terminal guard — interaction spec

The branch contract of [`guard.mts`](./guard.mts), the Cursor adapter of the terminal guard. It translates `beforeShellExecution` input into a command, and the engine's decision into a Cursor response; every decision is made by the engine, [`engine.mts`](../../.agent/terminal-guard/engine.mts), whose branches are in [its spec](../../.agent/terminal-guard/interaction.spec.md). Every function except `main` is exported and pure: the hook input, the allowlist text, and the settings text are handed in.

## `commandOf(record)`

- **`command` is a string.** Outcome: it.
- **`tool_input` is a plain object whose `command` is a string.** Dependency call: `isPlainObject`. Outcome: that command.
- **Neither.** Outcome: `""`.

## `responseBody(allowed)`

- **`allowed` holds.** Outcome: `{ permission: "allow" }`.
- **Otherwise.** Outcome: `{ continue: true, permission: "deny", agentMessage }` carrying the denial.

## `evaluate(raw, allowlistText, settingsText)`

Cursor carries no role into its hooks, as the [Environment contract](../../.agent/scope-guard/README.md#environment-contract) records, so every command is decided with no role, as the root session's.

- **`parseRecord(raw)` is `null`.** Dependency calls: `parseRecord`, then `decide` with no role and the empty command. Outcome: `responseBody` of a refusal.
- **Otherwise.** Dependency calls: `commandOf`, `parseAllowlist` of the allowlist text (a `null` text is a `null` allowlist), `parseWorktreeRoot` of the settings text (a `null` text is a `null` root), then `decide` with no role. Outcome: `responseBody` of that decision.

## `main()`

Calls `evaluate` with `readStdin()`, `readAllowlistFile()`, and `readSettingsFile()`; writes the response as JSON and exits `0`. It runs only when `isEntry(import.meta)` holds.
