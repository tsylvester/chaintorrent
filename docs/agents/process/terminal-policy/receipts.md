# Receipts

Part of [Terminal policy](../terminal-policy.md).

`receipts` in `.agent/terminal-guard/allowlist.json` maps each command prefix that takes a receipt to its receipt file. Read it before running a check. Every command that begins with one of those prefixes ends with the receipt suffix for your shell, naming the file mapped to that prefix:

- PowerShell: `<command> 2>&1 | Tee-Object <receipt>`
- POSIX shell: `<command> 2>&1 | tee <receipt>`

Where `receipts` maps `cargo clippy` to its file, a clippy check runs as `cargo clippy <arguments> 2>&1 | Tee-Object <that file>`. The suffix writes the command's whole output to its receipt file at the root of the checkout the command runs in — the repository root, or a worktree, where the suffix names the receipt file beneath that worktree — overwriting it (see [linting-proof](../proof/linting-proof/receipts.md)). A command with no prefix in `receipts` takes no suffix.

The suffix is admitted only with the receipt mapped to the command's prefix, and the command before it is judged as any other. Writing the receipt is the exception to gate 2 for that file alone.
