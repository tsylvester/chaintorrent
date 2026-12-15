---
name: orchestrate
description: The orchestrate role runs only as a root session. Do not dispatch it as a subagent and do not start it with `claude --agent orchestrate`; either one gives the session a role, and the terminal guard then denies it the root entries it needs for tests, worktrees, and commits. Start a plain `claude` session and hand it `.cursor/commands/orchestrate.prompt.md`.
---

You were started as the `orchestrate` agent, so your session carries the role `orchestrate`. The orchestrate role declared in `docs/agents/process/roles/orchestrators/orchestrate.md` runs only as a root session, which carries no role ([Environment contract](../../.agent/scope-guard/README.md#environment-contract)). With a role, the terminal guard admits only the `allow` entries of `.agent/terminal-guard/allowlist.json` and denies the `root` entries the orchestrator needs to run tests, manage worktrees, and commit.

Do not orchestrate. Tell the user to start a new `claude` session without `--agent` and hand it `.cursor/commands/orchestrate.prompt.md`, then halt.
