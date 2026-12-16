# Claude Code scope guard — interaction spec

The branch contract of [`scope-guard.mts`](./scope-guard.mts), the Claude Code adapter of the scope guard. It translates `PreToolUse` input into a call and a decision into a `PreToolUse` response; every decision is made by the engine, [`engine.mts`](../../.agent/scope-guard/engine.mts), whose branches are in [its spec](../../.agent/scope-guard/interaction.spec.md). Every function except `main` is exported and pure: the hook input, the environment, the platform, and the policy and settings readers are handed in.

## `targetsOf(tool, input)`

GitHub Copilot reports its tools under the Claude names but keeps its own input shape: its file tools (`view`, `edit`, `create`) name their target in `path`, and its search tools (`grep`, `glob`) name theirs in `paths`, a string or an array of strings. A key's paths are its value's non-blank strings: the value itself when it is a string, else each entry of an array.

- **`tool` is a write tool or `Read`, and `file_path`, else `notebook_path`, else `path` names a path.** Outcome: the paths of the first such key.
- **`tool` is any other tool, and `path`, else `paths` names a path.** Outcome: the paths of the first such key.
- **Otherwise.** Outcome: `[]`.

## `classify(record)`

`tool_input` is read when it is a plain object (dependency call: `isPlainObject`), else taken as `{}`.

- **`tool_name` is `Write`, `Edit`, `MultiEdit`, or `NotebookEdit`.** Dependency call: `targetsOf`. Outcome: one call of kind `write`, labelled by the tool, per found path; one with target `null` when none is found.
- **`tool_name` is `Read`, `Grep`, or `Glob`.** Dependency call: `targetsOf`. Outcome: one call of kind `read`, labelled by the tool, per found path; one with target `null` when none is found.
- **Anything else.** Outcome: one call of kind `other`, label the tool, target `null`.

## `projectDirOf(record, env)`

The first that holds decides:

- **`env.CLAUDE_PROJECT_DIR` is non-empty.** Outcome: it.
- **`cwd` is a string.** Outcome: it.
- **Neither holds.** Outcome: `""`.

## `responseBody(decision)`

- **The decision allows.** Outcome: `null`: no output, so Claude Code's own permission flow applies.
- **The decision denies.** Dependency call: `denialMessage`. Outcome: `{ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason } }`.

## `evaluate(raw, env, readPolicyText, readSettingsText, platform)`

Branches are taken in this order; the first whose condition holds decides.

The role is the record's `agent_type`, by the mechanism in the [Environment contract](../../.agent/scope-guard/README.md#environment-contract).

- **`parseRecord(raw)` is `null`.** Dependency call: `parseRecord`. Outcome: `null`. Input that cannot be read carries no role.
- **`roleOf(agent_type)` is `null`.** Dependency call: `roleOf`. Outcome: `null`. The call is the root session's, where the orchestrator runs.
- **`projectDirOf` is `""`.** Dependency call: `projectDirOf`. Outcome: `responseBody` of a deny, "the project directory is unknown".
- **Otherwise.** Dependency calls: `classify`, then `decideCall` with the role and both readers for each call in order. Outcome: `responseBody` of the first decision that denies, so a call naming several paths is admitted only when every path is; `null` when every call is admitted.

## `main()`

Calls `evaluate` with `readStdin()`, the process environment, `readPolicyFile`, `readSettingsFile`, and the process platform; writes the response as JSON when it is not `null`, and exits `0`. It runs only when `isEntry(import.meta)` holds.
