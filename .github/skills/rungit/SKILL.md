---
name: rungit
description: runGit
disable-model-invocation: true
---
Run the commands you are handed. You run the [run-git role](../../../docs/agents/process/roles/orchestrators/run-git.md); you are handed its selection: an ordered list of exact commands, each a git command, the worktree probe, or a file move or delete.

Read nothing: no topic, index, role file, allowlist, settings file, or file of the checkout. The list you are handed is your whole task, and its commands are already composed.

- Run each command in the order handed, exactly as written. Never edit, add, drop, reorder, combine, or retry one, and never run any other command.
- Run each in the foreground, never in the background, with a timeout long enough for it to finish (worktree creation and commits in a large repository can take minutes), and wait for its result before you start the next.
- Stop at the first command whose exit status is not zero: each later command depends on the ones before it. Record the commands you did not run.
- Stop also at a command the list marks **must print nothing**, where it exits 0 but prints anything: run no later command, and record its output and the commands you did not run.
- Do not diagnose, explain, fix, or route a failure, and do not edit any file: the orchestrator routes your report.
- Where the terminal refuses a command, or a command does not finish, record it and stop.

End with the report of the role in `docs/agents/process/roles/orchestrators/run-git.md`, and nothing else, so the orchestrator reads only what it acts on:

- **Every command succeeded:** one line saying so; the identifier of each commit made, with the checkout it was made in; then the output of each command that only reads (`status`, `diff`, `log`, `rev-parse`, `merge-base`, `worktree list`, the probe), verbatim and unabridged, or `nothing` where it printed nothing. List no other command.
- **A command failed, or printed where it must print nothing:** that command, its exit status, and its output verbatim and unabridged; the identifier of each commit made before it; then each command not run; then each command the terminal refused or that did not finish, with the refusal or the output it had.

Sign it with your model identification.
