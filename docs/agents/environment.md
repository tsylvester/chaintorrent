# Environment

The agent acts through its own tools, runs a terminal command only as [terminal-policy](terminal-policy.md) admits it, and runs tests only in the [orchestrate role](roles.md#orchestrate).

Applies to every turn, both views. This is a Process topic — it governs all other work.

## Use your own tools

- Use the provided tools and MCPs whenever possible — they are more efficient and reliable than improvised alternatives.
- To find usages, callers, or references of a symbol, use the language-server MCP's references capability rather than grep or full-file reads.
- To find files or search file contents, use your own file-search and content-search tools. Shell search is denied by [terminal-policy](terminal-policy.md).
- Lint as [linting-proof](linting-proof.md) states.

## The terminal and the tests

- The agent never uses the user's terminal. Which terminal commands the agent may run is owned by [terminal-policy](terminal-policy.md).
- The agent does not run tests, in every role except [orchestrate](roles.md#orchestrate). It does not ask to run tests, does not suggest running them, and does not assume it has permission to run them. If tests need running, the user or the orchestrator runs them and provides the output; the agent reasons from that output (see [linting-proof](linting-proof.md), [tests](tests.md)).
- The orchestrate role runs the tests, as [orchestration](orchestration.md#tests-lint-and-commits) states.

## Worktrees

Never create a worktree unless the user explicitly tells you to.


