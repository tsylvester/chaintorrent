# The two-gate test

Part of [Terminal policy](../terminal-policy.md).

A command may run only if it passes **both** gates:

1. **No internal-tool equivalent.** If the agent's own tools (read a file, search, glob, edit, fetch a URL) already do it, the terminal form is denied — it strips the intent guarantees those tools enforce (`cat | grep` bypasses "read this file"; `curl` duplicates the fetch tool without its governed egress).
2. **Read-only.** No mutation, no program execution, no network.

Both gates. Read-only but has an internal equivalent still fails (gate 1). No equivalent but executes or mutates still fails (gate 2).

The `format` category is admitted as an exception to gate 2, to the build roles and [validate](../roles/planning/validate.md) the `roles` map names, and to the root session, alone: it rewrites layout only, over one package (`cargo fmt -p <package>` in the Rust binding). The root session runs it only in a unit's worktree, on a `format-check` failure whose files all lie in that unit's write set ([orchestration](../orchestration/checks-and-live-verification.md)).

`mkdir` is admitted as an exception to gate 2, to the roles the `roles` map names alone: it creates only empty directories, which the file tools cannot.

The root session's commands, listed under `root` in `.agent/terminal-guard/allowlist.json`, are admitted as the exception to gate 2 for the root session alone, where the [orchestrator](../roles/orchestrators/orchestrate.md) and interactive user-driven sessions run: for the [orchestrator](../roles/orchestrators/orchestrate.md), they run package tests, doctests, and microbenchmarks; run the `format` category on a unit's format-check failure; run dependency-advisory checks; run fuzz targets at their configured cadence; run scheduled live adapter port-verification checks; create and remove each unit's worktree; inspect working-tree diff state and commit history (`git log`, `git rev-parse`) to enter a session by its [handoff](../orchestration/handoff.md); stage and commit, by path, the files of a unit in its worktree; and bring those files into the main checkout and commit them there ([workplan-structure](../../standards/structure/workplan-structure/commits.md)).

Prefix matching cannot exclude an all-files flag or an extra path, so the orchestrator names each file of the unit and nothing else. The `roles` map admits the `test` and `bench` categories, the same exception to gate 2, to the [implement](../roles/implementation/implement.md) and [revise](../roles/implementation/revise.md) roles alone, which run them over their package in their own worktree to fix their own failures before the orchestrator confirms them. `git rm --` admits the orchestrator's deletion of a committed resolved [owner-queue](../orchestration/owner-queue.md) item; the path-scoped `rm` / `Remove-Item` of `paths` admit deleting an uncommitted one beneath `docs/owner-queue/`, and the path-scoped `mv` / `Move-Item` admit moving a handoff to `.agent/handoffs/archive/` ([engine](engine.md)).

In any root session, `root` also admits listing worktrees, checking commit ancestry and diffs against the active branch, pruning stale worktree metadata, and removing worktrees beneath `worktreeRoot` whose non-receipt changes are already committed to the active branch so `worktreeRoot` stays limited to the active working set ([orchestration](../orchestration/units-and-worktrees.md)).

A command run in a worktree names its location: git takes `git -C <worktree>`, and every other tool takes the worktree through its own manifest or path arguments. The engine judges a `git -C <worktree>` command as the command without that location, where `<worktree>` lies beneath the `worktreeRoot` of `.agent/orchestrate/settings.json`.
