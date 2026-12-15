# GitHub Copilot terminal guard

Approximates [docs/agents/process/terminal-policy.md](../docs/agents/process/terminal-policy.md) for GitHub Copilot agent mode in VS Code. Copilot's hard block is the shared terminal guard, which it runs from `.claude/settings.json`; its terminal auto-approve list decides only what runs *without asking you*.

The policy **text** reaches Copilot as instruction via `.github/copilot-instructions.md` → `docs/agents/index.md` → `process/terminal-policy.md`. The settings below are the declarative hardening.

## Activate

The entries live in [`.vscode/settings.json`](settings.json) (repo-committed, shared with the team). If you already have a `.vscode/settings.json`, merge the `chat.tools.terminal.autoApprove` key into it. Depending on your VS Code / Copilot version the setting may instead be named `github.copilot.chat.tools.terminal.autoApprove` (older builds used separate `.allowlist` / `.denylist` objects) — verify against your version and rename if needed.

Keep the Copilot agent session in interactive **Agent** mode throughout the planning stage (`interview` and `orchestratePlanning`): in **Autopilot** mode, VS Code intercepts interactive question cards and returns a synthetic `"user is not available"` reply instead of prompting you, preventing owner interviews. Switch on **Autopilot** with **Assisted Permissions** only once the planning stage is complete and you start unattended build orchestration (`orchestrate`). (If a build `orchestrate` session launches in **Manual** with **Manual Permissions**, orchestration may pause to request approval on commands despite this list admitting them.)

## Set the allowlist — a second copy, in VS Code format

Copilot reads the hooks in `.claude/settings.json`, so the terminal guard hard-blocks every command `.agent/terminal-guard/allowlist.json` does not admit, and admits its `root` entries to the root session alone. This list only decides which admitted commands run **without asking you**, and it cannot tell the root session from a subagent, so it holds the `allow` and `root` prefixes together, as the bound toolchains expand them. The root session's path-scoped moves and deletes beneath `.agent/handoffs/` and `docs/owner-queue/` still ask you, because the `rm` pattern below asks. Without them, an unattended orchestrated run stops at each command to wait for your approval. Keep them in sync with the shared allowlist:

- `"cargo check": true` — auto-approve (runs without prompting). Add the prefixes your `toolchains` binding names for each other language.
- `"/^\\s*git\\s+(add|commit|push)\\b/": false` — never auto-approve (always ask you).

A `false` entry means **always require your approval**, not a hard block — Copilot has no mechanism to refuse outright. The metacharacter pattern `"/[;&|`$()<>]/": false` forces a prompt on any composed command.

## Limits

- **Soft.** The docs describe auto-approve as "a hint"; Copilot still routes many commands through manual approval regardless, and an org Copilot policy can override local settings. The real guard is **you** approving — treat this as convenience + a nudge, not enforcement.
- **Two copies to maintain.** This list duplicates the shared allowlist in VS Code's format; update both when your toolchain's checks change.
- The pre-execution engine is the Claude Code adapter, registered in `.claude/settings.json`; this list adds no enforcement of its own.

