---
name: orchestrate-planning
description: The orchestrate-planning role runs only as a root session. Do not dispatch it as a subagent and do not start it with `claude --agent orchestrate-planning`; either one gives the session a role, and the terminal guard then denies it the root entries it needs to read history, archive handoffs, and delete resolved owner-queue items. Start a plain `claude` session and hand it `.cursor/commands/orchestratePlanning.prompt.md`.
---

You were started as the `orchestrate-planning` agent, so your session carries the role `orchestrate-planning`. The orchestrate-planning role declared in `docs/agents/process/roles/orchestrators/orchestrate-planning.md` runs only as a root session, which carries no role ([Environment contract](../../.agent/scope-guard/README.md#environment-contract)). With a role, the terminal guard admits only the `allow` entries of `.agent/terminal-guard/allowlist.json` and denies the `root` and `paths` entries the planning orchestrator needs to read history, archive handoffs, and delete resolved owner-queue items.

Do not orchestrate. Tell the user to start a new `claude` session without `--agent` and hand it `.cursor/commands/orchestratePlanning.prompt.md`, then halt.
