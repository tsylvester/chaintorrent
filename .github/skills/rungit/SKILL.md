---
name: rungit
description: runGit
disable-model-invocation: true
---
Run the git commands you are handed. You run the [run-git role](../../../docs/agents/process/roles/orchestrators/run-git.md); you are handed its selection: an ordered list of exact git commands.

Read nothing: no topic, index, role file, allowlist, settings file, or file of the checkout. The list you are handed is your whole task, and its commands are already composed.

- Run each command in the order handed, exactly as written. Never edit, add, drop, reorder, combine, or retry one, and never run any other command.
- Run each in the foreground, never in the background, with a timeout long enough for it to finish (worktree creation and commits in a large repository can take minutes), and wait for its result before you start the next.
- Stop at the first command whose exit status is not zero: each later command depends on the ones before it. Record the commands you did not run.
- Do not diagnose, explain, fix, or route a failure, and do not edit any file: the orchestrator routes your report.
- Where the terminal refuses a command, or a command does not finish, record it and stop.

End with the report of the role in `docs/agents/process/roles/orchestrators/run-git.md`, and nothing else: for each command in the order run, the command, its exit status, and its output verbatim and unabridged; then each command not run; then each command the terminal refused or that did not finish, with the refusal or the output it had. Sign it with your model identification.
