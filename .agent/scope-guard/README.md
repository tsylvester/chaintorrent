# Scope guard

Enforces each orchestrated run's file scope ([docs/agents/orchestration.md](../../docs/agents/orchestration.md)): the files a run may read and the files it may write, by role. The roles and their prefixes are data in [`policy.json`](./policy.json). This file states the engine's rules. The engine is one module, [`engine.ts`](./engine.ts), with its branch contract in [`interaction.spec.md`](./interaction.spec.md). Each adapter imports it and only translates its tool's hook input into a call and the engine's decision into its tool's response.

## Environment contract

The orchestrator sets these on every run it dispatches:

- `AGENT_ROLE` — the run's role, a key of `roles` in `policy.json`.
- `AGENT_WRITE_PATHS` — a JSON array of repo-relative paths the run may write, the files its role prompt names. It is the expansion of the `$AGENT_WRITE_PATHS` entry.

A session with no `AGENT_ROLE` is not an orchestrated run, and the guard makes no decision for it.

## The engine

A tool call is admitted if and only if:

- `AGENT_ROLE` is unset, **or**
- the policy is readable, `AGENT_ROLE` names a role in it, the call's path resolves inside the project, and the path is admitted by the role's list for the call's kind: `read` for a read call, `write` for a write call.

A path is admitted by a list when the list is `any`, or when, after normalization, the path equals an entry or lies beneath it. Normalization makes the path relative to the project directory, uses `/` separators, and on Windows compares without case. A read call with no path reads from the project root, so it is admitted only by `any`. Every other case is a deny: an unknown role, an unreadable policy, an unparsable call, a path outside the project, and a write call with no path all fail closed.

The guard bounds files, not regions. That a generate or fix run wrote only its node's region of the workplan file is checked by the orchestrator's diff gate.

## Adapters

- **Claude Code (script hook, hard).** [`.claude/hooks/scope-guard.ts`](../../.claude/hooks/scope-guard.ts), registered as a `PreToolUse` hook in [`.claude/settings.json`](../../.claude/settings.json), with its branch contract in [`scope-guard.interaction.spec.md`](../../.claude/hooks/scope-guard.interaction.spec.md). Read calls are `Read`, `Grep`, and `Glob`; write calls are `Write`, `Edit`, `MultiEdit`, and `NotebookEdit`. Shell commands are governed by the terminal guard.
- **Cursor (script hook).** [`.cursor/scope-guard/guard.ts`](../../.cursor/scope-guard/guard.ts), registered in [`.cursor/hooks.json`](../../.cursor/hooks.json) as a `beforeReadFile` hook and as a `preToolUse` hook matching `Write|Delete|Grep`, with its branch contract in [`interaction.spec.md`](../../.cursor/scope-guard/interaction.spec.md). Read calls are `beforeReadFile` and `Grep`; write calls are `Write` and `Delete`. Cursor documents no `tool_input` shape for `Write`, `Delete`, or `Grep`, so the adapter reads the first of `file_path`, `path`, `target_file`, `target_directory`, and `directory`; a write naming none of them is denied, and a `Grep` naming none reads from the project root. Cursor documents the variables it sets for hooks but not whether a hook inherits the rest of the agent's environment, so an orchestrated Cursor run must confirm `AGENT_ROLE` reaches the hook before relying on the guard.
