# Environment

The agent acts through its own tools, runs a terminal command only as [terminal-policy](terminal-policy.md) admits it, and runs tests only in a [run-checks](roles/orchestrators/run-checks.md) run the [orchestrate role](roles/orchestrators/orchestrate.md) dispatches, and, in their own worktree, the [implement](roles/implementation/implement.md), [revise](roles/implementation/revise.md), and [validate](roles/planning/validate.md) roles.

Applies to every turn, both views. This is a Process topic — it governs all other work.

## Use your own tools

- Use the provided tools and MCPs whenever possible — they are more efficient and reliable than improvised alternatives.
- To find usages, callers, or references of a symbol, use the language-server MCP's references capability rather than grep or full-file reads.
- To find files or search file contents, use your own file-search and content-search tools. Shell search is denied by [terminal-policy](terminal-policy.md).
- Lint as [linting-proof](proof/linting-proof.md) states.

## The terminal and the tests

- The agent never uses the user's terminal. Which terminal commands the agent may run is owned by [terminal-policy](terminal-policy.md).
- Read-only type-checks, lints, and documentation verification (over private and public items with unresolved references denied) run as [terminal-policy](terminal-policy.md) and [linting-proof](proof/linting-proof.md) state.
- The agent does not run tests in any role except [run-checks](roles/orchestrators/run-checks.md), on the dispatch of [orchestrate](roles/orchestrators/orchestrate.md), and, over its package in its own worktree, [implement](roles/implementation/implement.md), [revise](roles/implementation/revise.md), and [validate](roles/planning/validate.md) after it applies edits ([linting-proof](proof/linting-proof/once-after-edits.md)).
- It runs live service port-verification runs only in [run-checks](roles/orchestrators/run-checks.md), on that dispatch, and makes commits only as [workplan-structure](../standards/structure/workplan-structure/commits.md) states.
- It does not ask to run tests, does not suggest running them, and does not assume it has permission to run them. Outside those roles, the user or the orchestrator runs tests and provides the output; the agent reasons from that output (see [linting-proof](proof/linting-proof.md), [tests](../standards/testing/tests.md)).
- The [orchestrate role](roles/orchestrators/orchestrate.md) dispatches package tests and scheduled live adapter port-verification runs to [run-checks](roles/orchestrators/run-checks.md), as [orchestration](orchestration/checks-and-live-verification.md) states, runs no check command itself, and makes the commits [workplan-structure](../standards/structure/workplan-structure/commits.md) states; the owner makes the document commits of an [orchestrate-planning](roles/orchestrators/orchestrate-planning.md) session.

## Worktrees

Never create a worktree unless the user explicitly tells you to. The [orchestrate role](roles/orchestrators/orchestrate.md) keeps the pool of worktrees beneath `worktreeRoot`, as [orchestration](orchestration/units-and-worktrees.md) states. Free worktrees stay in it between sessions, so any other root-session agent removes one only when the user asks, and may prune stale worktree records. A dispatched run works in the worktree its selection names and neither creates nor removes worktrees.

A worktree holds only committed files. Installed dependencies, local settings files, and generated code reach it only from the owner, since no agent installs anything. Where a check cannot run for want of one, the orchestrator writes an [owner-queue](orchestration/owner-queue.md) question naming the worktree, what is missing, and the command that supplies it, and the unit is held. It is never treated as a failure of the unit's code.

## The branch

In a repo that holds [adopted code](../standards/structure/workplan-structure/adopted.md), agents work only on a branch the owner made for them. At entry, and before the first commit of a session, an orchestrator has a [run-git](roles/orchestrators/run-git.md) run return `git rev-parse --abbrev-ref HEAD`; on `main`, `master`, or the repo's default branch it dispatches nothing that writes, and asks the owner to switch. The owner merges that branch, and no agent does.
