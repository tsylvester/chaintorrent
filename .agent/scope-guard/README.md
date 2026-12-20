# Scope guard

Enforces each orchestrated run's file scope ([docs/agents/process/orchestration.md](../../docs/agents/process/orchestration.md)): the files a run may read and the files it may write, by role. The roles and their prefixes are data in [`policy.json`](./policy.json); each role's mode, selection, and product are declared in its role file, listed in [docs/agents/process/roles.md](../../docs/agents/process/roles.md#role-files). This file states the engine's rules. The engine is one module, [`engine.mts`](./engine.mts), with its branch contract in [`interaction.spec.md`](./interaction.spec.md). Each adapter imports it and only translates its tool's hook input into a call and the engine's decision into its tool's response.

## Environment contract

A dispatched run's role reaches the guards by its tool's mechanism below. `AGENT_ROLE` names the value that mechanism carries, a key of `roles` in `policy.json`. A session whose tool carries no role is the root session, where the orchestrator runs: the scope guard makes no decision for it, and the terminal guard admits it the `root` entries of `.agent/terminal-guard/allowlist.json` ([terminal-policy](../../docs/agents/process/terminal-policy/engine.md)).

- **Claude Code.**
  - Mechanism: the `agent_type` field of the hook input. A tool call inside a subagent carries the subagent's name, the `name` of its definition; a session started with `--agent` carries that agent's name. Sources: [hooks](https://code.claude.com/docs/en/hooks), [subagents](https://code.claude.com/docs/en/sub-agents).
  - The [orchestrator](../../docs/agents/process/roles/orchestrators/orchestrate.md) runs as the root session, started without `--agent`, so it carries no role; each dispatched run carries the name of the definition it was dispatched as.
  - A hook process inherits the session's environment, so the guards read no role from the environment.
- **GitHub Copilot.**
  - Mechanism: the `agent_type` field (`agentType` in camelCase input) of a hook fired inside a subagent; a root agent's hook input carries no agent field. Source: [hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference).
  - The orchestrator runs as the root session, which carries no role, and each dispatched run carries its own subagent type.
  - A value set for the orchestrator's session does not reach the runs it dispatches.
  - The Copilot CLI reads the hooks in `.claude/settings.json`; the cloud agent reads only `.github/hooks/`. Source: [VS Code hooks](https://code.visualstudio.com/docs/copilot/customization/hooks).
- **Cursor.**
  - Mechanism: none. The input of `beforeReadFile`, `preToolUse`, and `beforeShellExecution` carries no agent identifier; only `subagentStart` receives the subagent's type, and nothing carries it to the run's later hooks. Source: [hooks](https://cursor.com/docs/agent/hooks), served at `docs.grok.com/build/agents-window/hooks`.
  - Neither the orchestrator's root session nor a dispatched run carries a role into its tool hooks.
  - The scope guard's Cursor adapter reads `AGENT_ROLE` from the session's environment, so a value set there reaches every run of that session alike, and a session without it is the root session's. The terminal guard's Cursor adapter reads no role, so it decides every command as the root session's.
- **Codex.**
  - Mechanism: the `agent_type` field of the hook input of a hook fired inside a subagent, which names the subagent's type or profile. Sources: [hooks](https://learn.chatgpt.com/docs/hooks), [subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents).
  - The orchestrator runs as the root session, whose hooks fire outside a subagent and carry no agent type; each dispatched run carries its own agent type.
  - Subagents inherit the parent session's sandbox and approval settings, and a custom agent file cannot override them. This repo registers no Codex hook, so Codex holds the Declarative tier of [terminal-policy](../../docs/agents/process/terminal-policy/enforcement.md).
- **Devin / Windsurf.**
  - Mechanism: none. Hook input carries `session_id`, `prompt_id`, `tool_name`, and `tool_input`, with no subagent identifier; a subagent's role is a profile whose `allowed-tools` no hook receives. Sources: [hooks](https://docs.devin.ai/cli/extensibility/hooks/overview.md), [subagents](https://docs.devin.ai/cli/subagents.md); the Windsurf Cascade hooks page redirects to [Devin Local customizations](https://docs.devin.ai/desktop/cascade/hooks).
  - Its tier is Instruction, per [terminal-policy](../../docs/agents/process/terminal-policy/enforcement.md): the root session's commands and every role's limits hold as instructions the run reads, with no hard block.

## The engine

A tool call is admitted if and only if:

- the call carries no role: the root session's, **or**
- the policy is readable and the role is not one of its roles: the agent is not one the policy governs, **or**
- the policy is readable, the role names a role in it, the call's path resolves inside the project, the call is not a write to a path the policy's `protected` list admits, and the path is admitted by the role's list for the call's kind: `read` for a read call, `write` for a write call.

The `protected` list names the paths no role may write, whatever its own `write` list admits: the files that decide what runs when a check runs, and what passes it: the test runner's configuration, the measuring wrapper it starts, and the orchestration settings that hold the test budgets. A policy with no `protected` list protects nothing. Only the root session, which carries no role, writes a protected path. A protected path beneath a worktree is judged relative to that worktree, as every path is, so each worktree's copy is protected too.

A path is admitted by a list when the list is `any`, or when, after normalization, the path equals an entry or lies beneath it. Normalization makes the path relative to the project directory — or, for a path beneath a worktree in the `worktreeRoot` that `.agent/orchestrate/settings.json` names, relative to that worktree — uses `/` separators, and on Windows compares without case. A read call with no path reads from the project root, so it is admitted only by `any`. Every other case is a deny: an unreadable policy, an unparsable call, a path outside the project, and a write call with no path all fail closed.

The guard bounds a role's path prefixes, not a specific run's selection. That a run wrote only its role's product for its selected milestone, package, or folder — for example, that a [generate](../../docs/agents/process/roles/planning/generate.md) run edited only the selected folder's module documentation and an [implement](../../docs/agents/process/roles/implementation/implement.md) run touched only the selected node folder — is checked by [the orchestrator's](../../docs/agents/process/roles/orchestrators/orchestrate.md) diff gate.

## Runtime

The engine and adapters are TypeScript run directly by Node; tests run with `node --test`. The `.mts` extension makes each file an ES module whatever `package.json` lies above the repo. Every hook command is `node` with a repo-relative path and no shell variables, so it runs alike in every agent that reads the registration, whichever shell that agent hands the command to. GitHub Copilot reads the hooks in `.claude/settings.json` and reports its tools under the Claude names, so the Claude Code adapter serves it too. For the root session the guard makes no decision; where the role is carried in the hook input, input that cannot be read carries no role.

### Requirements and limits

- **Node version.** The `node` on the `PATH` is 22.18 or later, the first release that strips TypeScript types without a flag. An older Node cannot load the guard, and the hook errors.
- **Working folder.** The agent runs hook commands from the repo root, where the repo-relative path resolves. A hook run from any other folder cannot find its script, and the hook errors. Copilot documents no working folder for hooks.
- **A hook that errors.** Claude Code and Cursor (whose `failClosed` defaults to false) let the tool call proceed unguarded. Copilot denies the tool call, so every governed tool is blocked until the error is fixed. A timeout proceeds in all three.

## Adapters

- **Claude Code (script hook, hard).** [`.claude/hooks/scope-guard.mts`](../../.claude/hooks/scope-guard.mts), registered as a `PreToolUse` hook in [`.claude/settings.json`](../../.claude/settings.json), with its branch contract in [`scope-guard.interaction.spec.md`](../../.claude/hooks/scope-guard.interaction.spec.md). It reads the role from the hook input's `agent_type`. Read calls are `Read`, `Grep`, and `Glob`; write calls are `Write`, `Edit`, `MultiEdit`, and `NotebookEdit`. Copilot sends its tools under these names with its own input shape, a file tool's target in `path` and a search tool's targets in `paths`, so the adapter reads those keys after Claude Code's, and admits a call naming several paths only when the role admits every one. Shell commands are governed by the terminal guard.
- **Cursor (script hook).** [`.cursor/scope-guard/guard.mts`](../../.cursor/scope-guard/guard.mts), registered in [`.cursor/hooks.json`](../../.cursor/hooks.json) as a `beforeReadFile` hook and as a `preToolUse` hook matching `Write|Delete|Grep`, with its branch contract in [`interaction.spec.md`](../../.cursor/scope-guard/interaction.spec.md). It reads the role from the session's `AGENT_ROLE`. Read calls are `beforeReadFile` and `Grep`; write calls are `Write` and `Delete`. Cursor documents no `tool_input` shape for `Write`, `Delete`, or `Grep`, so the adapter reads the first of `file_path`, `path`, `target_file`, `target_directory`, and `directory`; a write naming none of them is denied, and a `Grep` naming none reads from the project root.
