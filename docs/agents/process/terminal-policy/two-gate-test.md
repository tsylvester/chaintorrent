# The two-gate test

Part of [Terminal policy](../terminal-policy.md).

A command may run only if it passes **both** gates:

1. **No internal-tool equivalent.** If the agent's own tools (read a file, search, glob, edit, fetch a URL) already do it, the terminal form is denied — it strips the intent guarantees those tools enforce (`cat | grep` bypasses "read this file"; `curl` duplicates the fetch tool without its governed egress).
2. **Read-only.** No mutation, no program execution, no network.

Both gates. Read-only but has an internal equivalent still fails (gate 1). No equivalent but executes or mutates still fails (gate 2).

The `format` category is admitted as an exception to gate 2, to the build roles, [validate](../roles/planning/validate.md), and [run-checks](../roles/orchestrators/run-checks.md) the `roles` map names, alone: it rewrites layout only, over one package (`cargo fmt -p <package>` in the Rust binding). A run-checks run runs it first in each check pass over a unit's worktree, where it rewrites only the files the unit's runs touched ([orchestration](../orchestration/checks-and-live-verification.md)).

`mkdir` is admitted as an exception to gate 2, to the roles the `roles` map names alone: it creates only empty directories, which the file tools cannot.

The root session's commands, listed under `root` in `.agent/terminal-guard/allowlist.json`, are admitted as the exception to gate 2 for the root session alone, where the [orchestrator](../roles/orchestrators/orchestrate.md) and interactive user-driven sessions run: read-only git inspection, the read-only worktree probe (`node .agent/orchestrate/probe.mts`, which runs only `rev-parse`, `worktree list`, `status`, `merge-base --is-ancestor`, and `diff --name-only` and reads receipt files; [handoff](../orchestration/handoff.md)), and the repository-changing git commands of [run-git](../roles/orchestrators/run-git.md), which a harness whose guard sees no role judges as the root session's. The orchestrators run none of these git commands, nor the probe, themselves ([the orchestrator](../orchestration/the-orchestrator.md)); the guard cannot tell them from an interactive session, so that rule is theirs to keep.

The `roles` map admits those repository-changing git commands to [run-git](../roles/orchestrators/run-git.md), which runs them for the orchestrators so git never runs in the background. It also admits [run-git](../roles/orchestrators/run-git.md) the read-only git commands and the worktree probe, and [run-checks](../roles/orchestrators/run-checks.md) `git status`.

Prefix matching cannot exclude an all-files flag or an extra path, so the orchestrator names each file of the unit and nothing else.

The orchestrator runs no check command: the `roles` map admits the `test`, `bench`, `advisory`, `fuzz`, and `format` categories, the exception to gate 2, to [run-checks](../roles/orchestrators/run-checks.md), which runs package tests, doctests, and microbenchmarks, the `format` category, dependency-advisory checks, fuzz targets at their configured cadence, and scheduled live adapter port-verification checks, each as the exact command the orchestrator hands it.

The `roles` map admits the `test` and `bench` categories, the same exception, to the [implement](../roles/implementation/implement.md), [revise](../roles/implementation/revise.md), and [optimize](../roles/implementation/optimize.md) roles as well, which run them over their package in their own worktree to fix their own failures, or prove their own cost remedies, before a run-checks run confirms them, and the `test` category to [validate](../roles/planning/validate.md), which runs it in its own worktree to prove the edits it applied. The `test` category is also admitted to [amend-adopted](../roles/implementation/amend-adopted.md), to prove its pins and its change, with `git diff --`, which is read-only, to prove that no temporary break remains.

`git rm --` admits deleting a committed resolved [owner-queue](../orchestration/owner-queue.md) item, and the files of a folder a [removal commit](../../standards/structure/workplan-structure/commits.md) removes, each in a run-git run; the path-scoped `rm` / `Remove-Item` of `paths` admit deleting an uncommitted one beneath `docs/owner-queue/`, and the path-scoped `mv` / `Move-Item` admit moving a handoff to `.agent/handoffs/archive/` ([engine](engine.md)).

In any root session, `root` also admits listing worktrees, checking commit ancestry and diffs against the active branch, pruning stale worktree metadata, and removing a worktree beneath `worktreeRoot` where the pool's removal rule allows it ([orchestration](../orchestration/units-and-worktrees.md)).

A command run in a worktree names its location: git takes `git -C <worktree>`, and every other tool takes the worktree through its own manifest or path arguments. The engine judges a `git -C <worktree>` command as the command without that location, where `<worktree>` lies beneath the `worktreeRoot` of `.agent/orchestrate/settings.json`.
