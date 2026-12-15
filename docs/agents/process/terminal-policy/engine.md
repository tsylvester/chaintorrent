# The engine (canonical spec)

Part of [Terminal policy](../terminal-policy.md).

The engine is one module, `.agent/terminal-guard/engine.mts`, with its branch contract in `.agent/terminal-guard/interaction.spec.md`. Each script-hook adapter imports it and only translates its tool's hook input and output; the allowlist **data** is shared.

The engine reads the role by the mechanism recorded in `.agent/scope-guard/README.md`, "Environment contract":

- for a session with no role — the root session, where the orchestrator runs — it admits the `allow` entries and the `root` entries, and the path-scoped commands of `paths`;
- for a dispatched run carrying a role, it admits the `allow` entries and the entries the `roles` map names for that role, if any.

It first expands each category entry: `@<category>` in `allow`, `root`, or `roles`, or as a key of `receipts`, stands for every command prefix a language's `toolchains` binding lists under that category. The toolchain binding is the only place a tool is named ([By category](by-category.md)).

The engine first removes a leading `git -C <worktree>` location whose `<worktree>` lies beneath the `worktreeRoot` of `.agent/orchestrate/settings.json`. The composition-metacharacter and prefix rules below apply to every session and role. A command is allowed if and only if:

- it is non-empty, **and**
- outside an admitted [receipt suffix](receipts.md), it contains no shell-composition metacharacter — `;` `&` `|` `<` `>` `` ` `` `$` `(` `)` or newline. An allowlisted verb chained to anything else (`cargo check && rm -rf x`) must not pass, **and**
- it equals an entry admitted for its role, or begins with such an entry followed by a space.

Entries are **literal command prefixes**, not regex — no user-authored pattern footguns. Deny-by-default: an empty allowlist blocks everything. Unreadable input or allowlist → deny (fail closed).

**Path-scoped commands.** A key of `paths` (such as `mv` or `Remove-Item`) admits the root session a command whose first word is that key, which passes no flag, and whose every operand — unquoted, with `\` made `/` and a leading `./` removed — is relative, holds no `..` segment, and lies strictly beneath one of the key's folders. These are the root session's file moves and deletes: archiving a [handoff](../orchestration/handoff.md) and deleting a resolved [owner-queue](../orchestration/owner-queue.md) item.
