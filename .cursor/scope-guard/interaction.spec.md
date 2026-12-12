# Cursor scope guard — interaction spec

The branch contract of [`guard.mts`](./guard.mts), the Cursor adapter of the scope guard. It translates Cursor hook input into a call and a decision into a Cursor response; every decision is made by the engine, [`engine.mts`](../../.agent/scope-guard/engine.mts), whose branches are in [its spec](../../.agent/scope-guard/interaction.spec.md). Every function except `main` is exported and pure: the environment, the platform, and the policy and settings readers are handed in.

## `toolInputOf(record)`

- **`tool_input` is a plain object.** Dependency call: `isPlainObject`. Outcome: that object.
- **`tool_input` is a string holding a JSON object.** Dependency call: `parseRecord`. Outcome: the parsed object.
- **Anything else.** Outcome: `{}`.

## `pathIn(input)`

- **One of `file_path`, `path`, `target_file`, `target_directory`, `directory`, tried in that order, is a non-blank string.** Outcome: the first such value.
- **None is.** Outcome: `null`.

## `classify(record)`

- **`hook_event_name` is `beforeReadFile`.** Outcome: kind `read`, label `Read`, target `file_path` when it is a string, else `null`.
- **`tool_name` is `Write` or `Delete`.** Dependency call: `toolInputOf`, `pathIn`. Outcome: kind `write`, label the tool, target the found path.
- **`tool_name` is `Grep`.** Dependency call: `toolInputOf`, `pathIn`. Outcome: kind `read`, label `Grep`, target the found path.
- **Anything else.** Outcome: kind `other`, label the tool, target `null`.

## `projectDirOf(record, env)`

The first that holds decides:

- **`env.CURSOR_PROJECT_DIR` is non-empty.** Outcome: it.
- **`env.CLAUDE_PROJECT_DIR` is non-empty.** Outcome: it.
- **`workspace_roots` is an array whose first item is a string.** Outcome: that item.
- **`cwd` is a string.** Outcome: it.
- **None holds.** Outcome: `""`.

## `responseBody(event, decision)`

- **The decision allows.** Outcome: `{ permission: "allow" }`.
- **The decision denies and `event` is `beforeReadFile`.** Dependency call: `denialMessage`. Outcome: `{ permission: "deny", user_message }`.
- **The decision denies on any other event.** Dependency call: `denialMessage`. Outcome: the same, with `agent_message` equal to `user_message`.

## `evaluate(raw, env, readPolicyText, readSettingsText, platform)`

Branches are taken in this order; the first whose condition holds decides.

Cursor carries no role into its tool hooks; the role is the session's `env.AGENT_ROLE`, as the [Environment contract](../../.agent/scope-guard/README.md#environment-contract) records.

- **`roleOf(env.AGENT_ROLE)` is `null`.** Dependency call: `roleOf`. Outcome: `responseBody` of an allow. The session is the root session, where the orchestrator runs.
- **`parseRecord(raw)` is `null`, or its `hook_event_name` is not a string.** Dependency call: `parseRecord`. Outcome: `responseBody` of a deny, "the hook input could not be read".
- **`projectDirOf` is `""`.** Dependency call: `projectDirOf`. Outcome: `responseBody` of a deny, "the project directory is unknown".
- **Otherwise.** Dependency calls: `classify`, then `decideCall` with the role and both readers. Outcome: `responseBody` of that decision.

## `main()`

Calls `evaluate` with `readStdin()`, the process environment, `readPolicyFile`, `readSettingsFile`, and the process platform; writes the response as JSON and exits `0`. It runs only when `isEntry(import.meta)` holds.
