---
trigger: always_on
---

# Terminal policy (pointer)

Follow [docs/agents/process/terminal-policy.md](../../docs/agents/process/terminal-policy.md) and the index at [docs/agents/index.md](../../docs/agents/index.md).

Terminal command execution is **denied by default**. Only the read-only static-analysis and documentation-verification commands listed in the policy's allowlist may run — type-check, lint, and private+public documentation verification (plus `cargo fmt --all`). File reading and search go through the internal tools (never `cat`/`grep`/`find`); web references go through the fetch tool (never `curl`/`wget`); tests, running the app, installs, and any mutation are denied outside the `orchestrate` role.

This environment enforces by **instruction only** — there is no hard pre-execution block. If a denied command is genuinely needed, stop and ask the user to run it.

