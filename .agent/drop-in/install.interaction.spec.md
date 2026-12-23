# Drop-in installer — interaction spec

The branch contract of [`install.mts`](./install.mts): it copies this harness into an existing repo, adds files only, and never changes a file the repo holds. The owner runs it from a checkout of the harness; no agent does. What it could not place is left for the [drop-in role](../../docs/agents/process/roles/orchestrators/drop-in.md) to merge with the owner. It has been tested only against repos its tests create.

## `isHarnessFile(path)`

- **`path` equals an entry of `HARNESS_PATHS`, or lies beneath one that ends in `/`, and no `LOCAL_PATHS` pattern matches it.** Outcome: `true`.
- **Otherwise.** Outcome: `false`. A file of this checkout's own work (its planning documents, readme, handoffs, worktrees, build output, receipts, and local settings) is never installed.

## `refusal(state)`

Each condition refuses the install, and the first that holds is returned:

- **The target is not the root folder of a git repo, or is this harness.** Outcome: a refusal.
- **The report file already exists.** Outcome: a refusal; an installed harness is not updated by this script.
- **The repo has no commit, or no branch is checked out.** Outcome: a refusal.
- **The branch is the repo's default branch, `main`, or `master`.** Outcome: a refusal naming the command that makes a new branch.
- **The working tree holds any change, an untracked file included.** Outcome: a refusal.
- **Otherwise.** Outcome: `null`.

## `classify(file, source, host)`

- **`host` is `absent`.** Outcome: `install`.
- **`host` holds the same text, apart from line endings.** Outcome: `same`.
- **`host` holds other text, or its path leaves the repo through a link.** Outcome: `conflict`.

## `main()`

- **A refusal.** Outcome: it writes nothing, prints the refusal to standard error, and exits 1.
- **Otherwise.** Outcome, exiting 0:
  - each `install` file is copied, failing rather than replacing a file that appears meanwhile;
  - each `conflict` leaves the repo's file as it is, and writes the harness's version to `.agent/drop-in/incoming/<path>.incoming`;
  - `.agent/drop-in/report.json` holds `sourceCommit`, `branch`, `installed`, `conflicts`, `occupied` (the repo's own files beneath the folders planning writes), and `ignored` (each installed file or receipt the repo's ignore rules exclude);
  - standard output holds the counts, the warning that drop-in is untested, and the next step.
