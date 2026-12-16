# Enforcement is per-environment

Part of [Terminal policy](../terminal-policy.md).

Capability varies; the policy is the portable floor every tool honors as instruction. Adapters, by capability:

- **Script-hook (hard):** Claude Code, Cursor, and GitHub Copilot (which runs the Claude Code adapter from `.claude/settings.json`, and whose `.vscode/settings.json` auto-approve list holds the `allow`, `root`, and `roles` prefixes, as the bound toolchains expand them, so admitted commands run without a prompt) — run the engine, hard-block before the command executes. The allowlist lives once in `.agent/terminal-guard/allowlist.json`.
- **Declarative (coarser):** Codex (sandbox + approval policy). Cannot run the engine; they approximate the policy in the tool's own config, and the allowlist must be **re-expressed** there in the tool's format.
- **Instruction (soft):** Devin / Windsurf — the policy as a rule the agent reads; no hard block.

Each environment folder documents its own allowlist mechanism and its limits.
