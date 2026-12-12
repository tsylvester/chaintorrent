# Terminal policy

Agents are restrained to their internal tools. Terminal command execution is denied by default; a tiny allowlist admits only read-only static analysis that has no internal-tool equivalent. This topic owns the **policy**; enforcement is per-environment (see each environment's terminal-guard adapter).

Cited by: every environment's instruction file and terminal-guard adapter. Governed by all Process topics.

## The two-gate test

A command may run only if it passes **both** gates:

1. **No internal-tool equivalent.** If the agent's own tools (read a file, search, glob, edit, fetch a URL) already do it, the terminal form is denied — it strips the intent guarantees those tools enforce (`cat | grep` bypasses "read this file"; `curl` duplicates the fetch tool without its governed egress).
2. **Read-only.** No mutation, no program execution, no network.

Both gates. Read-only but has an internal equivalent still fails (gate 1). No equivalent but executes or mutates still fails (gate 2).

`cargo fmt --all` is admitted as an exception to gate 2: it is non-destructive.

`mkdir` is admitted as an exception to gate 2: it creates only empty directories, which the file tools cannot.

The root session's commands, listed under `root` in `.agent/terminal-guard/allowlist.json`, are admitted as the exception to gate 2 for the root session alone, where the [orchestrator](roles.md#orchestrate) runs: they run package tests, doctests, and microbenchmarks; run scheduled live adapter port-verification checks; create and remove each unit's worktree; inspect working-tree diff state; stage and commit, by path, the files of a unit in its worktree; and bring those files into the main checkout and commit them there ([workplan-structure](workplan-structure.md#commits)). Prefix matching cannot exclude an all-files flag or an extra path, so the orchestrator names each file of the unit and nothing else.

A command run in a worktree names its location: git takes `git -C <worktree>`, and every other tool takes the worktree through its own manifest or path arguments. The engine judges a `git -C <worktree>` command as the command without that location, where `<worktree>` lies beneath the `worktreeRoot` of `.agent/orchestrate/settings.json`.

<a id="receipt-suffix"></a>
## Receipts

`receipts` in `.agent/terminal-guard/allowlist.json` maps each command prefix that takes a receipt to its receipt file. Read it before running a check. Every command that begins with one of those prefixes ends with the receipt suffix for your shell, naming the file mapped to that prefix:

- PowerShell: `<command> 2>&1 | Tee-Object <receipt>`
- POSIX shell: `<command> 2>&1 | tee <receipt>`

Where `receipts` maps `cargo clippy` to its file, a clippy check runs as `cargo clippy <arguments> 2>&1 | Tee-Object <that file>`. The suffix writes the command's whole output to its receipt file at the root of the checkout the command runs in — the repository root, or a worktree, where the suffix names the receipt file beneath that worktree — overwriting it (see [linting-proof](linting-proof.md#work-receipts)). A command with no prefix in `receipts` takes no suffix.

The suffix is admitted only with the receipt mapped to the command's prefix, and the command before it is judged as any other. Writing the receipt is the exception to gate 2 for that file alone.

## By category

**Allowed** (the static proof surface every build and lint role depends on across TypeScript, Rust, and private external-runtime counterparts):

- read-only type-check — e.g. `deno check`, `tsc --noEmit`, `cargo check`, `forge build`
- read-only lint — e.g. `deno lint`, `eslint` (no `--fix`), `biome check` (no `--write`), `cargo clippy`, `cargo fmt --check`, `forge fmt --check`
- documentation verification (private and public items alike, unresolved cross-references denied) — e.g. `cargo doc`, `deno doc`, `typedoc`
- formatting — `cargo fmt --all`, which is non-destructive: it rewrites layout only
- directory creation — `mkdir`, which creates only empty directories

**Denied, and why:**

- file read/search (`cat`, `head`, `grep`, `find`, `ls`) — gate 1: use Read / Grep / Glob
- web fetch (`curl`, `wget`) — gate 1: use the internal fetch tool
- test / app execution — gate 2: state is proven by the compiler, not by running; except the root session's commands
- mutation (`git add`/`commit` outside the root session's commits, `fmt --write`, file writes) — gate 2
- installs (`npm i`, `deno add`) — gate 2: mutation + network + supply chain

## Asymmetry — bias to deny

A false deny is cheap: the agent asks, the user runs it. A false allow is expensive: an intent bypass or an unreviewed mutation. So the allowlist is the smallest set the methodology needs, and everything unlisted is denied.

## The engine (canonical spec)

The engine is one module, `.agent/terminal-guard/engine.mts`, with its branch contract in `.agent/terminal-guard/interaction.spec.md`. Each script-hook adapter imports it and only translates its tool's hook input and output; the allowlist **data** is shared.

The engine reads the role by the mechanism recorded in `.agent/scope-guard/README.md`, "Environment contract":

- for a session with no role — the root session, where the orchestrator runs — it admits the `allow` entries and the `root` entries;
- for a dispatched run carrying any role, it admits the `allow` entries alone.

The engine first removes a leading `git -C <worktree>` location whose `<worktree>` lies beneath the `worktreeRoot` of `.agent/orchestrate/settings.json`. The composition-metacharacter and prefix rules below apply to every session and role. A command is allowed if and only if:

- it is non-empty, **and**
- outside an admitted [receipt suffix](#receipt-suffix), it contains no shell-composition metacharacter — `;` `&` `|` `<` `>` `` ` `` `$` `(` `)` or newline. An allowlisted verb chained to anything else (`deno check && rm -rf x`) must not pass, **and**
- it equals an entry admitted for its role, or begins with such an entry followed by a space.

Entries are **literal command prefixes**, not regex — no user-authored pattern footguns. Deny-by-default: an empty allowlist blocks everything. Unreadable input or allowlist → deny (fail closed).

## Enforcement is per-environment

Capability varies; the policy is the portable floor every tool honors as instruction. Adapters, by capability:

- **Script-hook (hard):** Claude Code, Cursor, and GitHub Copilot (which runs the Claude Code adapter from `.claude/settings.json`, and whose `.vscode/settings.json` auto-approve list holds the `allow` and `root` entries so admitted commands run without a prompt) — run the engine, hard-block before the command executes. The allowlist lives once in `.agent/terminal-guard/allowlist.json`.
- **Declarative (coarser):** Codex (sandbox + approval policy). Cannot run the engine; they approximate the policy in the tool's own config, and the allowlist must be **re-expressed** there in the tool's format.
- **Instruction (soft):** Devin / Windsurf — the policy as a rule the agent reads; no hard block.

Each environment folder documents its own allowlist mechanism and its limits.

## Precedence

This policy outranks the statement of work. An agent that runs a denied command, or routes around the guard, is defective — comply, and if a command is genuinely needed, stop and ask the user to run it.


