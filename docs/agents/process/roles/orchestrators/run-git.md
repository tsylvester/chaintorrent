# run-git

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md), reading no topic: its prompt and its selection are its whole context.
- **Selection:** the exact commands of one step an orchestrator composed, in order: git commands, read-only ones included, the worktree probe (`node .agent/orchestrate/probe.mts`), and the path-scoped file moves and deletes of the [terminal-policy](../../terminal-policy/engine.md); each command that must print nothing for the next to run marked so.
- **Sources:** its selection, and nothing else: no topic, planning document, module documentation, allowlist, or file of the checkout.
- **Product:** the repository changes its commands make; **no other content**, no edit by its own file tools, and no other command.
- **Report:** only what the orchestrator acts on. Where every command succeeded, one line saying so, then the identifier of each commit made, then the output of each command that only reads, verbatim, or `nothing` where it printed nothing; no other command is listed. Where one failed, or printed where it must print nothing: that command, its exit status, and its output verbatim; the identifier of each commit made before it; then each command not run because of it; then each command the terminal refused or that did not finish, with the refusal or the output it had.
- **Routes:**
  - the report → the orchestrator that dispatched it, which reads each commit identifier from it and rebuilds and reruns a failed step.
