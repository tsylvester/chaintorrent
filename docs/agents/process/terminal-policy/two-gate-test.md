# The two-gate test

Part of [Terminal policy](../terminal-policy.md).

A command may run only if it passes **both** gates:

1. **No internal-tool equivalent.** If the agent's own tools (read a file, search, glob, edit, fetch a URL) already do it, the terminal form is denied — it strips the intent guarantees those tools enforce (`cat | grep` bypasses "read this file"; `curl` duplicates the fetch tool without its governed egress).
2. **Read-only.** No mutation, no program execution, no network.

Both gates. Read-only but has an internal equivalent still fails (gate 1). No equivalent but executes or mutates still fails (gate 2).

`cargo fmt --all` is admitted as an exception to gate 2: it is non-destructive.

`mkdir` is admitted as an exception to gate 2: it creates only empty directories, which the file tools cannot.

The root session's commands, listed under `root` in `.agent/terminal-guard/allowlist.json`, are admitted as the exception to gate 2 for the root session alone, where the [orchestrator](../roles/orchestrators/orchestrate.md) and interactive user-driven sessions run: for the [orchestrator](../roles/orchestrators/orchestrate.md), they run package tests, doctests, and microbenchmarks; run dependency-advisory checks; run fuzz targets at their configured cadence; run scheduled live adapter port-verification checks; create and remove each unit's worktree; inspect working-tree diff state; stage and commit, by path, the files of a unit in its worktree; and bring those files into the main checkout and commit them there ([workplan-structure](../../standards/structure/workplan-structure/commits.md)). Prefix matching cannot exclude an all-files flag or an extra path, so the orchestrator names each file of the unit and nothing else.

In any root session, `root` also admits listing worktrees, checking commit ancestry and diffs against the active branch, pruning stale worktree metadata, and removing worktrees beneath `worktreeRoot` whose non-receipt changes are already committed to the active branch so `worktreeRoot` stays limited to the active working set ([orchestration](../orchestration/units-and-worktrees.md)).

A command run in a worktree names its location: git takes `git -C <worktree>`, and every other tool takes the worktree through its own manifest or path arguments. The engine judges a `git -C <worktree>` command as the command without that location, where `<worktree>` lies beneath the `worktreeRoot` of `.agent/orchestrate/settings.json`.
