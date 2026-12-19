# run-git

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md), reading no topic: its prompt and its selection are its whole context.
- **Selection:** the exact git commands of one step an orchestrator composed, in order.
- **Sources:** its selection, and nothing else: no topic, planning document, module documentation, allowlist, or file of the checkout.
- **Product:** the repository changes its commands make; **no other content**, no edit by its own file tools, and no other command.
- **Report:** each command in the order run, with its exit status and its output verbatim; then each command not run because an earlier one failed; then each command the terminal refused or that did not finish, with the refusal or the output it had.
- **Routes:**
  - the report → the orchestrator that dispatched it, which reads each commit identifier from it and rebuilds and reruns a failed step.
