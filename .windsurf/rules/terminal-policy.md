---
trigger: always_on
---

# Terminal policy (pointer)

Follow [docs/agents/process/terminal-policy.md](../../docs/agents/process/terminal-policy.md) and the index at [docs/agents/index.md](../../docs/agents/index.md).

Terminal command execution is **denied by default**. Only the commands the policy's allowlist (`.agent/terminal-guard/allowlist.json`) admits may run: every role gets the typecheck, lint, format-check, and doc categories bound to each toolchain in its `toolchains` map, and some roles also get the format category. File reading and search go through the internal tools (never `cat`/`grep`/`find`); web references go through the fetch tool (never `curl`/`wget`); tests, running the app, installs, and any mutation are denied outside the `orchestrate` role.

This environment enforces by **instruction only** — there is no hard pre-execution block. If a denied command is genuinely needed, stop and ask the user to run it.

