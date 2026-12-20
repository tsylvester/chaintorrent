# Scope guard engine — interaction spec

The branch contract of [`engine.mts`](./engine.mts), the engine both adapters import. The rules it implements are stated in [`README.md`](./README.md); this spec states each function's branches as condition, decision, dependency call, and outcome. Every function except `isEntry`, `readPolicyFile`, `readSettingsFile`, and `readStdin` is pure: the role value, the platform, the worktree root, and the policy and settings readers are handed in.

## `isPlainObject(value)`

- **`value` is a non-null object that is not an array.** Outcome: `true`.
- **Anything else.** Outcome: `false`.

## `parseRecord(raw)`

- **`raw` is a JSON object that is not an array.** Outcome: that object.
- **Anything else, invalid JSON included.** Outcome: `null`.

## `parsePolicy(text)`

- **Text is not JSON.** Outcome: `null`.
- **The value is not an object, or has no own `roles`, or `roles` is not a plain object.** Outcome: `null`.
- **The value has an own `protected` that is not an array of strings.** Outcome: `null`.
- **A role is not a plain object, or its `read` or `write` is neither `"any"` nor an array of strings.** Outcome: `null`.
- **Every role is well formed.** Outcome: the policy, holding each role's `read` and `write` as given, and `protected` as given, or `[]` when the value has no own `protected`.

## `parseWorktreeRoot(text)`

- **`text` is a JSON object whose own `worktreeRoot` is a non-blank string.** Dependency call: `parseRecord`. Outcome: that string, trimmed, with `\` made `/` and one trailing `/` removed.
- **Anything else.** Outcome: `null`.

## `normalize(projectDir, target, platform, worktreeRoot)`

- **`target` resolves to `projectDir`.** Outcome: `""`.
- **`target` resolves outside `projectDir`: the relative path is absolute, or its first segment is `..`.** Outcome: `null`.
- **`worktreeRoot` is not `null`, and the relative path, with `/` separators and compared without case on `win32`, is `<worktreeRoot>/<name>` or lies beneath it, `<name>` one segment.** Outcome: the path relative to `<worktreeRoot>/<name>` (`""` for the worktree itself), with `/` separators, lower-cased on `win32`.
- **`target` resolves inside `projectDir`, `platform` is `win32`.** Outcome: the relative path with `/` separators, lower-cased.
- **`target` resolves inside `projectDir`, any other platform.** Outcome: the relative path with `/` separators, case kept.

A directory whose name begins with `..`, such as `..cache`, lies inside the project.

## `admits(list, relative, platform)`

- **`list` is `"any"`.** Outcome: `true`.
- **`relative` is `""`, the project root, and `list` is not `"any"`.** Outcome: `false`.
- **An entry of `list`, with `\` made `/`, one trailing `/` removed, and lower-cased on `win32`, is non-empty and equals `relative` or is a prefix of `relative` followed by `/`.** Outcome: `true`.
- **No entry matches.** Outcome: `false`. An entry that is empty after normalization matches nothing.

## `decide(policy, role, projectDir, call, platform, worktreeRoot)`

Branches are taken in this order; the first whose condition holds decides.

- **`policy` is `null`.** Outcome: deny, "the scope policy is unreadable".
- **`role` is not an own key of `policy.roles`.** Outcome: allow. The agent is not one the policy governs.
- **`call.kind` is `other`.** Outcome: allow.
- **`call.kind` is `write` and `call.target` is `null`.** Outcome: deny, "`label` named no path".
- **`normalize` of `call.target`, or of `.` when it is `null`, is `null`.** Dependency call: `normalize`. Outcome: deny, "`target` is outside the project".
- **`call.kind` is `write` and `admits` holds for `policy.protected`.** Dependency call: `admits`. Outcome: deny, "`path` is protected: no role may write it". A protected path beneath a worktree is judged relative to that worktree, so every worktree's copy is protected too.
- **`admits` holds for the role's list of `call.kind`.** Dependency call: `admits`. Outcome: allow.
- **Otherwise.** Outcome: deny, "the `role` role may not `kind` `path`", with the project root named "the project root".

## `roleOf(value)`

`value` is the role value an adapter reads by its tool's mechanism ([README](./README.md#environment-contract), "Environment contract").

- **`value` is not a string, or is blank.** Outcome: `null`. The run carries no role.
- **Otherwise.** Outcome: `value`, trimmed.

## `decideCall(role, projectDir, call, readPolicyText, readSettingsText, platform)`

- **Always.** Dependency calls: `readPolicyText(projectDir)` then `parsePolicy` (a `null` text is a `null` policy), `readSettingsText(projectDir)` then `parseWorktreeRoot` (a `null` text is a `null` root), `decide`. Outcome: that decision.

## `denialMessage(reason)`

- **Always.** Outcome: "Blocked by the repo's scope guard: `reason`. Policy: .agent/scope-guard/policy.json; orchestrated runs: docs/agents/process/orchestration.md".

## `readPolicyFile(projectDir)`

Reads `.agent/scope-guard/policy.json` beneath `projectDir`; returns its text, or `null` when it cannot be read.

## `readSettingsFile(projectDir)`

Reads `.agent/orchestrate/settings.json` beneath `projectDir`; returns its text, or `null` when it cannot be read.

## `isEntry(meta)`

- **`meta.main` is a boolean.** Outcome: it.
- **Otherwise.** Outcome: whether `meta.url` is the file URL of the entry script, `process.argv[1]` resolved.

## `readStdin()`

- **Standard input reads to its end.** Outcome: its text, as UTF-8.
- **Reading fails.** Outcome: `""`, which an adapter's `evaluate` reads as input carrying no role where the role is carried in the input, and otherwise as no decision outside an orchestrated run and as unreadable input within one.
