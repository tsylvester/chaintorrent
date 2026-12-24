---
name: runchecks
description: runChecks
disable-model-invocation: true
---
Run the checks you are handed. You run the [run-checks role](../../../docs/agents/process/roles/orchestrators/run-checks.md); you are handed its selection: a checkout, and an ordered list of exact commands, each command that takes a receipt already carrying its receipt suffix.

Read nothing: no topic, index, role file, allowlist, settings file, or file of the checkout. The list you are handed is your whole task, and its commands are already composed.

- Run each command in the order handed, exactly as written. Never edit, add, drop, reorder, combine, or retry one, and never run any other command.
- Run each in the foreground, never in the background, with a timeout long enough for it to finish (test, bench, fuzz, and advisory commands can take many minutes), and wait for its result before you start the next.
- Run every command in the list, whether or not an earlier one failed, except a command the list marks to run only if an earlier one exits 0: where that one did not, record it as not run and go on to the next.
- Do not diagnose, explain, fix, or route a failure, and do not edit any file: the orchestrator routes your report.
- Where the terminal refuses a command, or a command does not finish, record it and go on to the next.

End with the report of the role in `docs/agents/process/roles/orchestrators/run-checks.md`, and nothing else: for each command in the order run, the command, its exit status, and, where its exit status is not zero, its output names a warning or an error, or it is a `git ... status` command, its output verbatim and unabridged; then each command not run because the one it depends on did not exit 0; then each command the terminal refused or that did not finish, with the refusal or the output it had. Sign it with your model identification.
