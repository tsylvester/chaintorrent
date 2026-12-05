# Scope guard engine — interaction spec

The branch contract of [`engine.mts`](./engine.mts), the engine both adapters import. The rules it implements are stated in [`README.md`](./README.md); this spec states each function's branches as condition, decision, dependency call, and outcome. Every function except `isEntry`, `readPolicyFile`, and `readStdin` is pure: the environment, the platform, and the policy reader are handed in.

## `isPlainObject(value)`

- **`value` is a non-null object that is not an array.** Outcome: `true`.
- **Anything else.** Outcome: `false`.

## `parseRecord(raw)`

- **`raw` is a JSON object that is not an array.** Outcome: that object.
- **Anything else, invalid JSON included.** Outcome: `null`.

## `parsePolicy(text)`

- **Text is not JSON.** Outcome: `null`.
- **The value is not an object, or has no own `roles`, or `roles` is not a plain object.** Outcome: `null`.
- **A role is not a plain object, or its `read` or `write` is neither `"any"` nor an array of strings.** Outcome: `null`.
- **Every role is well formed.** Outcome: the policy, holding each role's `read` and `write` as given.

## `parseWritePaths(raw)`

- **`raw` is absent or blank.** Outcome: `[]`.
- **`raw` is a JSON array of strings.** Outcome: that array.
- **`raw` is not JSON, or is JSON other than an array of strings.** Outcome: `null`.

## `normalize(projectDir, target, platform)`

- **`target` resolves to `projectDir`.** Outcome: `""`.
- **`target` resolves outside `projectDir`: the relative path is absolute, or its first segment is `..`.** Outcome: `null`.
- **`target` resolves inside `projectDir`, `platform` is `win32`.** Outcome: the relative path with `/` separators, lower-cased.
- **`target` resolves inside `projectDir`, any other platform.** Outcome: the relative path with `/` separators, case kept.

A directory whose name begins with `..`, such as `..cache`, lies inside the project.

## `expand(list, writePaths)`

- **An entry is `$AGENT_WRITE_PATHS`.** Outcome: replaced by every entry of `writePaths`, in order.
- **Any other entry.** Outcome: kept, in order.

## `admits(list, relative, writePaths, platform)`

- **`list` is `"any"`.** Outcome: `true`.
- **`relative` is `""`, the project root, and `list` is not `"any"`.** Outcome: `false`.
- **An entry of the expanded list, with `\` made `/`, one trailing `/` removed, and lower-cased on `win32`, is non-empty and equals `relative` or is a prefix of `relative` followed by `/`.** Dependency call: `expand`. Outcome: `true`.
- **No entry matches.** Outcome: `false`. An entry that is empty after normalization matches nothing.

## `decide(policy, role, writePaths, projectDir, call, platform)`

Branches are taken in this order; the first whose condition holds decides.

- **`policy` is `null`.** Outcome: deny, "the scope policy is unreadable".
- **`role` is not an own key of `policy.roles`.** Outcome: deny, "the role '`role`' is not in the scope policy".
- **`writePaths` is `null`.** Outcome: deny, "AGENT_WRITE_PATHS is not a JSON array of paths".
- **`call.kind` is `other`.** Outcome: allow.
- **`call.kind` is `write` and `call.target` is `null`.** Outcome: deny, "`label` named no path".
- **`normalize` of `call.target`, or of `.` when it is `null`, is `null`.** Dependency call: `normalize`. Outcome: deny, "`target` is outside the project".
- **`admits` holds for the role's list of `call.kind`.** Dependency call: `admits`. Outcome: allow.
- **Otherwise.** Outcome: deny, "the `role` role may not `kind` `path`", with the project root named "the project root".

## `roleOf(env)`

- **`env.AGENT_ROLE` is absent or blank.** Outcome: `null`. The session is not an orchestrated run.
- **Otherwise.** Outcome: `env.AGENT_ROLE`, trimmed.

## `decideCall(role, env, projectDir, call, readPolicyText, platform)`

- **Always.** Dependency calls: `readPolicyText(projectDir)` then `parsePolicy` (a `null` text is a `null` policy), `parseWritePaths(env.AGENT_WRITE_PATHS)`, `decide`. Outcome: that decision.

## `denialMessage(reason)`

- **Always.** Outcome: "Blocked by the repo's scope guard: `reason`. Policy: .agent/scope-guard/policy.json; orchestrated runs: docs/agents/orchestration.md".

## `readPolicyFile(projectDir)`

Reads `.agent/scope-guard/policy.json` beneath `projectDir`; returns its text, or `null` when it cannot be read.

## `isEntry(meta)`

- **`meta.main` is a boolean.** Outcome: it.
- **Otherwise.** Outcome: whether `meta.url` is the file URL of the entry script, `process.argv[1]` resolved.

## `readStdin()`

- **Standard input reads to its end.** Outcome: its text, as UTF-8.
- **Reading fails.** Outcome: `""`, which every adapter's `evaluate` reads as no decision outside an orchestrated run and as unreadable input within one.
