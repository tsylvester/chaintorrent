# Environment

The agent acts through its own tools, runs a terminal command only as [terminal-policy](terminal-policy.md) admits it, and runs tests only in the [orchestrate role](roles/orchestrate.md).

Applies to every turn, both views. This is a Process topic — it governs all other work.

## Use your own tools

- Use the provided tools and MCPs whenever possible — they are more efficient and reliable than improvised alternatives.
- To find usages, callers, or references of a symbol, use the language-server MCP's references capability rather than grep or full-file reads.
- To find files or search file contents, use your own file-search and content-search tools. Shell search is denied by [terminal-policy](terminal-policy.md).
- Lint as [linting-proof](linting-proof.md) states.

## The terminal and the tests

- The agent never uses the user's terminal. Which terminal commands the agent may run is owned by [terminal-policy](terminal-policy.md).
- Read-only type-checks, lints, and documentation verification (over private and public items with unresolved references denied) run as [terminal-policy](terminal-policy.md) and [linting-proof](linting-proof.md) state.
- The agent does not run tests or live service port-verification runs in any role except [orchestrate](roles/orchestrate.md), and makes no git commit in any role except [orchestrate](roles/orchestrate.md), which commits as [workplan-structure](workplan-structure.md#commits) states. It does not ask to run tests, does not suggest running them, and does not assume it has permission to run them. Outside `orchestrate`, the user or the orchestrator runs tests and provides the output; the agent reasons from that output (see [linting-proof](linting-proof.md), [tests](tests.md)).
- The [orchestrate role](roles/orchestrate.md) runs package tests and scheduled live adapter port-verification runs, as [orchestration](orchestration.md#tests-lint-and-live-verification) states, and makes the commits [workplan-structure](workplan-structure.md#commits) states; the owner makes document commits.

## Worktrees

Never create a worktree unless the user explicitly tells you to. The [orchestrate role](roles/orchestrate.md) creates and removes a worktree for each unit as [orchestration](orchestration.md#units-and-worktrees) states; a dispatched run works in the worktree its selection names and creates none.


