# Claude Code terminal guard — interaction spec

The branch contract of [`guard.mts`](./guard.mts), the Claude Code adapter of the terminal guard. It translates `PreToolUse` input into a command and a role, and the engine's decision into a `PreToolUse` response; every decision is made by the engine, [`engine.mts`](../../.agent/terminal-guard/engine.mts), whose branches are in [its spec](../../.agent/terminal-guard/interaction.spec.md). Every function except `main` is exported and pure: the hook input, the allowlist text, and the settings text are handed in.

## `commandOf(record)`

- **`tool_input` is a plain object whose `command` is a string.** Dependency call: `isPlainObject`. Outcome: that command.
- **Anything else.** Outcome: `""`.

## `outcomeOf(allowed)`

- **`allowed` holds.** Outcome: exit code `0`, no output: no opinion, so Claude Code's own permission flow applies.
- **Otherwise.** Outcome: exit code `2`, the denial on stderr, and on stdout `{ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason } }` carrying the denial.

## `evaluate(raw, allowlistText, settingsText)`

The role is the record's `agent_type`, by the mechanism in the [Environment contract](../../.agent/scope-guard/README.md#environment-contract).

- **`parseRecord(raw)` is `null`.** Dependency calls: `parseRecord`, then `decide` with no role and the empty command. Outcome: `outcomeOf` of a refusal.
- **Otherwise.** Dependency calls: `commandOf`, `roleOf(agent_type)`, `parseAllowlist` of the allowlist text (a `null` text is a `null` allowlist), `parseWorktreeRoot` of the settings text (a `null` text is a `null` root), then `decide`. Outcome: `outcomeOf` of that decision.

## `main()`

Calls `evaluate` with `readStdin()`, `readAllowlistFile()`, and `readSettingsFile()`; writes the outcome's stderr and stdout when non-empty, and exits with its code. It runs only when `isEntry(import.meta)` holds.
