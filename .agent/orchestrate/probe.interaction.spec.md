# Orchestrator worktree probe — interaction spec

The branch contract of [`probe.mts`](./probe.mts): one read-only report of the worktrees beneath `worktreeRoot`, against which the [orchestrate role](../../docs/agents/process/roles/orchestrators/orchestrate.md) checks its [handoff's](../../docs/agents/process/orchestration/handoff.md) path lines. It reports facts and decides nothing: readiness stays with the orchestrator. It runs only read-only git commands (`rev-parse`, `worktree list`, `status`, `merge-base --is-ancestor`, `diff --name-only`) and reads receipt files. `parseWorktreeList`, `parseStatus`, `isNoise`, `tailLines`, and `probe` are exported; `probe` takes its git runner and receipt reader as dependencies.

## `parseWorktreeList(porcelain)`

- **Each block with a `worktree` and a `HEAD` line.** Outcome: one entry `{ path, head }`, in listed order.
- **A block with no `HEAD` line (a bare repository).** Outcome: no entry.

## `parseStatus(porcelain)`

- **Each non-empty line.** Outcome: one change `{ status, path }`: `status` is its two status columns, `path` the text after them.
- **A rename (`orig -> path`).** Outcome: `path` is the new path.
- **A quoted path.** Outcome: `path` is unquoted.

## `isNoise(path, receipts)`

- **`path` is a receipt file name at the worktree root.** Outcome: `true`.
- **`path`'s base name is a lockfile in `LOCKFILES`.** Outcome: `true`.
- **Otherwise.** Outcome: `false`.

## `tailLines(text, count)`

Outcome: the last `count` non-blank lines of `text`, each with trailing whitespace removed.

## `probe(root, worktreeRoot, receipts, requested, git, readReceipt)`

`HEAD` is read (dependency call: `git rev-parse HEAD`) and the worktrees listed (dependency call: `git worktree list --porcelain`); a worktree is in scope where its path lies beneath `<root>/<worktreeRoot>`.

- **`git rev-parse HEAD` fails.** Outcome: throws.
- **`requested` is empty.** Outcome: one record per worktree in scope, in listed order.
- **`requested` names paths.** Outcome: one record per requested path, resolved against `root`, in requested order.
- **A requested path is not a worktree in scope.** Outcome: `{ exists: false, head: null, landed: null, changes: [], receipts: [] }`.
- **Each worktree in scope.** Outcome: `{ path, exists: true, head, landed, changes, receipts }`, `path` relative to `root` with `/` separators:
  - `changes`: its uncommitted changes (dependency call: `git -C <worktree> status --porcelain --untracked-files=all`) that are not noise;
  - `landed`: `true` where its head is an ancestor of `HEAD` (dependency call: `git merge-base --is-ancestor`), or where every path in `git diff --name-only HEAD...<head>` that is not noise has no difference between its head and `HEAD` (dependency call: `git diff --name-only <head> HEAD -- <path> ...`); `false` where a path differs or a diff command fails;
  - `receipts`: for each receipt file name, sorted, present at its root (dependency call: `readReceipt`), `{ file, modified, tail }`, `modified` an ISO time and `tail` its last `TAIL_LINES` lines. A receipt does not record its command's exit status, so the probe reports no pass or fail; the reader judges the tail or reads the receipt.

## `main()`

Finds the repository root (dependency call: `git rev-parse --show-toplevel`), reads `worktreeRoot` from `.agent/orchestrate/settings.json` and the receipt file names from `receipts` in `.agent/terminal-guard/allowlist.json`, takes `requested` from its arguments, and writes `probe`'s report to standard output as JSON, exiting 0. Where the root, either file, or `worktreeRoot` cannot be read, or `probe` throws, it writes the error to standard error and exits 1.
