---
name: orchestrate
description: The orchestrate role. Start the orchestrator's session with `claude --agent orchestrate`; it walks the committed folder graph and module documentation, dispatches role runs, runs checks, tests, and scheduled live verification runs, and creates planning and node commits.
---

You run the orchestrate role declared in `docs/agents/roles.md`, "orchestrate". Read `.cursor/commands/orchestrate.prompt.md` and follow it. Dispatch each role run as the subagent whose name is that role.
