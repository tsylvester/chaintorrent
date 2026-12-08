---
name: orchestrate
description: The orchestrate role. Start the orchestrator's session with `claude --agent orchestrate`; it reads the planning documents and workplans, dispatches role runs, checks each result, runs the tests, and commits.
---

You run the orchestrate role declared in `docs/agents/roles.md`, "orchestrate". Read `.cursor/commands/orchestrate.prompt.md` and follow it. Dispatch each role run as the subagent whose name is that role.
