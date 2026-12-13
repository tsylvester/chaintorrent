# The engine (canonical spec)

Part of [Terminal policy](../terminal-policy.md).

The engine is one module, `.agent/terminal-guard/engine.mts`, with its branch contract in `.agent/terminal-guard/interaction.spec.md`. Each script-hook adapter imports it and only translates its tool's hook input and output; the allowlist **data** is shared.

The engine reads the role by the mechanism recorded in `.agent/scope-guard/README.md`, "Environment contract":

- for a session with no role — the root session, where the orchestrator runs — it admits the `allow` entries and the `root` entries;
- for a dispatched run carrying any role, it admits the `allow` entries alone.

The engine first removes a leading `git -C <worktree>` location whose `<worktree>` lies beneath the `worktreeRoot` of `.agent/orchestrate/settings.json`. The composition-metacharacter and prefix rules below apply to every session and role. A command is allowed if and only if:

- it is non-empty, **and**
- outside an admitted [receipt suffix](receipts.md), it contains no shell-composition metacharacter — `;` `&` `|` `<` `>` `` ` `` `$` `(` `)` or newline. An allowlisted verb chained to anything else (`deno check && rm -rf x`) must not pass, **and**
- it equals an entry admitted for its role, or begins with such an entry followed by a space.

Entries are **literal command prefixes**, not regex — no user-authored pattern footguns. Deny-by-default: an empty allowlist blocks everything. Unreadable input or allowlist → deny (fail closed).
