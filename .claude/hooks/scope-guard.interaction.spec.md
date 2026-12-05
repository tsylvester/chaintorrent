# Claude Code scope guard — interaction spec

The branch contract of [`scope-guard.ts`](./scope-guard.ts), the Claude Code adapter of the scope guard. It translates Claude Code `PreToolUse` input into a call and a decision into a Claude Code response; every decision is made by the engine, [`engine.ts`](../../.agent/scope-guard/engine.ts), whose branches are in [its spec](../../.agent/scope-guard/interaction.spec.md). Every function except `main` is exported and pure: the environment, the platform, and the policy reader are handed in.

## `targetOf(tool, input)`

- **`tool` is a write tool or `Read`, and `file_path` or else `notebook_path` is a non-blank string.** Outcome: the first such value.
- **`tool` is any other tool, and `path` is a non-blank string.** Outcome: it.
- **Otherwise.** Outcome: `null`.

## `classify(record)`

`tool_input` is read when it is a plain object (dependency call: `isPlainObject`), else taken as `{}`.

- **`tool_name` is `Write`, `Edit`, `MultiEdit`, or `NotebookEdit`.** Dependency call: `targetOf`. Outcome: kind `write`, label the tool, target the found path.
- **`tool_name` is `Read`, `Grep`, or `Glob`.** Dependency call: `targetOf`. Outcome: kind `read`, label the tool, target the found path.
- **Anything else.** Outcome: kind `other`, label the tool, target `null`.

## `projectDirOf(record, env)`

The first that holds decides:

- **`env.CLAUDE_PROJECT_DIR` is non-empty.** Outcome: it.
- **`cwd` is a string.** Outcome: it.
- **Neither holds.** Outcome: `""`.

## `responseBody(decision)`

- **The decision allows.** Outcome: `null`: no output, so Claude Code's own permission flow applies.
- **The decision denies.** Dependency call: `denialMessage`. Outcome: `{ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason } }`.

## `evaluate(raw, env, readPolicyText, platform)`

Branches are taken in this order; the first whose condition holds decides.

- **`roleOf(env)` is `null`.** Dependency call: `roleOf`. Outcome: `null`. The session is not an orchestrated run.
- **`parseRecord(raw)` is `null`.** Dependency call: `parseRecord`. Outcome: `responseBody` of a deny, "the tool call could not be read".
- **`projectDirOf` is `""`.** Dependency call: `projectDirOf`. Outcome: `responseBody` of a deny, "the project directory is unknown".
- **Otherwise.** Dependency calls: `classify`, then `decideCall` with the role. Outcome: `responseBody` of that decision.

## `main()`

Calls `evaluate` with `readStdin()`, the process environment, `readPolicyFile`, and the process platform; writes the response as JSON when it is not `null`, and exits `0`. It runs only when the file is executed directly.
