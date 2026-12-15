# Claude Code terminal guard

Enforces [docs/agents/process/terminal-policy.md](../../docs/agents/process/terminal-policy.md) in Claude Code. Claude Code is a **script-hook** environment: a `PreToolUse` hook runs a script that hard-**denies** a command before it executes. The hook fires *before* the permission-mode check, so it blocks even under `--dangerously-skip-permissions` / bypass mode.

## What's here

- `../settings.json` — wires the `PreToolUse` hook (fixed path Claude Code requires).
- `guard.mts` — imports the engine at `.agent/terminal-guard/engine.mts` + Claude's deny envelope; its branch contract is `interaction.spec.md` and its tests `guard.test.mts`.
- reads `../../.agent/terminal-guard/allowlist.json` — the shared allowlist (see below).

## Activate

`settings.json` is already in place. If you already had `.claude/settings.json`, merge the `hooks.PreToolUse` entry into your existing file rather than overwriting (keep your `permissions` and other keys). The `matcher` is `Bash|PowerShell`; add any other shell-executing tool names your setup exposes.

## Runtime

The guard runs under Node 22.18+, which strips TypeScript types natively. The `.mts` extension makes it an ES module whatever `package.json` lies above the repo. The command in `../settings.json` is repo-relative and uses no shell variables, so it runs alike in every agent that reads `.claude/settings.json`, whichever shell that agent hands the command to:

```json
{ "command": "node .claude/terminal-guard/guard.mts" }
```

### Requirements and limits

- **Node version.** The `node` on the `PATH` is 22.18 or later, the first release that strips TypeScript types without a flag. An older Node cannot load the guard, and the hook errors.
- **Working folder.** The agent runs hook commands from the repo root, where the repo-relative path resolves. A hook run from any other folder cannot find its script, and the hook errors. Copilot documents no working folder for hooks.
- **A hook that errors.** Claude Code lets the command run unguarded. Copilot denies it, so every shell command is blocked until the error is fixed. A timeout proceeds in both.
- **GitHub Copilot.** Copilot reads this registration from `.claude/settings.json` and reports its `bash` and `powershell` tools as `Bash`. The guard reads the command from `tool_input.command`; Copilot documents no field name for the shell tools' input, and a command found under no such field is empty, which the guard denies.

## Set the allowlist

The allowlist lives **once**, shared with every script-hook environment, in [`.agent/terminal-guard/allowlist.json`](../../.agent/terminal-guard/allowlist.json). It names tools in one place: `toolchains`, which binds each language's command prefixes to check categories (`typecheck`, `lint`, `format-check`, `doc`, `test`, and so on). `allow`, `root`, and `roles` admit categories (`@typecheck`) and a few literal prefixes. Bind your language's toolchain by copying its entries from `examples` into `toolchains`:

```json
{ "toolchains": { "typescript": { "typecheck": ["tsc --noEmit"], "lint": ["eslint"], "test": ["vitest run"] } } }
```

Entries under `root` are admitted, in addition to `allow`, to the root session, where the orchestrator runs, with the path-scoped moves and deletes of `paths`. The guard reads the role from the hook input's `agent_type`, as `.agent/scope-guard/README.md`, "Environment contract", records: a call with no role is the root session's, and a call carrying a role is a dispatched run's, admitted the `allow` entries and the entries `roles` names for that role.

Entry rules (full spec in the policy doc): each expanded entry is a **literal command prefix**; any shell metacharacter (`; & | > < ` `` ` `` ` $ ( )`) forces a deny even under an allowed prefix (`cargo check && rm -rf x` → denied), outside a receipt suffix (` 2>&1 | Tee-Object <file>` or ` 2>&1 | tee <file>`) naming the file `receipts` maps to the command's prefix or category; bind only commands that pass **both gates** — read-only *and* no internal-tool equivalent — apart from the exceptions the policy names.

## Limits

- **Hard enforcement, full policy** — Claude Code runs the engine, so this blocks exactly per the two-gate test, before the tool runs, even in bypass mode. No approximation.
- Allowlisted commands `exit 0` (no opinion) and fall through to normal permission handling — the hook guarantees denied commands are blocked, not that allowed ones skip your prompts. Add a matching `permissions` allow-rule if you want them prompt-free.

