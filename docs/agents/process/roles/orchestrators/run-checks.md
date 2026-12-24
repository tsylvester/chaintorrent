# run-checks

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md), reading no topic: its prompt and its selection are its whole context.
- **Selection:** one checkout (a unit's worktree, or the worktree the [orchestrate role](orchestrate.md) names for a strict, fuzz, live verification, scheduled advisory, or story test pass) and the ordered list of exact commands the orchestrator composed for it, each command that takes a receipt carrying its receipt suffix ([receipts](../../terminal-policy/receipts.md)), and each command that runs only if an earlier one exits 0 naming that one.
- **Sources:** its selection, and nothing else: no topic, planning document, module documentation, allowlist, or file of the checkout.
- **Product:** the receipts its commands write, and the layout rewrites of the `format` command its list holds; **no other content**, no edit by its own file tools, and no commit.
- **Report:** each command in the order run, with its exit status, and, for each whose exit status is not zero, whose output names a warning or an error, or that is a `git status` command, its output verbatim; then each command not run because the one it names did not exit 0; then each command the terminal refused or that did not finish, with the refusal or the output it had.
- **Routes:**
  - the report → [orchestrate](orchestrate.md), which routes each failure it holds as a failed check of the run whose unit it checked;
  - a command refused or not finished → [orchestrate](orchestrate.md), which redispatches the same selection up to `loopBound` times for the unit, then routes it to the owner queue.
  