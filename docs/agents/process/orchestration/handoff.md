# The handoff

Part of [Orchestration](../orchestration.md).

An orchestrator session's handoff is a file on disk that holds the session's current state path by path: what each open path does next, what each held path waits on, and which run each path has in flight. It is current to the session's last dispatch, return, or commit, so a session that crashes or compacts leaves the next reader a state it resumes from without rebuilding it.

## Address

- The live handoff is `.agent/handoffs/<role>@<entry sha>.md`, named for its entry point: the orchestrator role (`orchestrate` or `orchestrate-planning`) and the short identifier of `HEAD` when the session entered (`git rev-parse --short HEAD`). Each role has at most one live handoff.
- Prior handoffs live in `.agent/handoffs/archive/`.
- Writing the handoff, with the [owner queue ledger](owner-queue.md), is the one exception to the orchestrator authoring no content ([Orchestrator mode](../modes/orchestrator.md)).

## What it holds

One current section, with no separate entry and exit states:

- a header: the entry commit, and the latest commit the session has seen land;
- one line per open or held path, a path being one [unit](units-and-worktrees.md) or one story's run:
  - its worktree (in `orchestrate`), the folder, package, milestone, or document it covers, and the commit its worktree was created at or last moved to;
  - its counts against `loopBound` (redispatches, validate cycles, test attempts, cost attempts, lint attempts), as each applies;
  - its run in flight, if any: the role, the run's identifier, and the commit it was dispatched from;
  - its next steps, in route order (for example `run-checks -> validate -> node: <folder>`);
  - for a held path, what holds it and what releases it: a named commit landing, an owner-queue item resolving, or a run returning;
- each route waiting on a commit: a [detached](detached.md) route, a cross-reference validation waiting on the commit that holds its edit ([roles](../roles.md)), or a pending test held for another folder's correction;
- each report payload in transit to its next run, such as a [validate](../roles/planning/validate.md) item for [fix](../roles/planning/fix.md);
- each ready unit with no worktree yet, among them those the concurrency cap holds, with its next step, in [slot order](the-orchestrator.md);
- for [orchestrate](../roles/orchestrators/orchestrate.md), each upstream change waiting for a [document pass](../../standards/planning/planning-documents/document-walk.md#the-document-pass), with the document and what changed, or the held finding quoted, and the rule, released correction, or owner's answer that settled it; and, for a pass that is running, the commit it started from, the changes it took, each document still to validate or amend, and its counts against `loopBound`;
- for [orchestrate-planning](../roles/orchestrators/orchestrate-planning.md), the content hash of the regenerated `dependency_map` each loop pass began with, where the owner has not committed it ([document walk](../../standards/planning/planning-documents/document-walk.md));
- at wrap-up, a summary for the next session of what completed and what is ready next.

It holds nothing else: no history or narrative, no line for a path whose commit has landed, and no owner-queue item that holds none of its role's paths (the ledger holds those).

## When it is written

The orchestrator edits the handoff in place, changing only the lines an event affects, and never rewrites the whole file:

- **On dispatch:** the path's line records the run in flight.
- **On return:** the path's line records the run's outcome and the path's next step; each path the return opens or releases is walked alone, and its line records its next step.
- **On commit:** the landed path's line is removed; each path the commit opens or releases is walked alone, and its line records its next step; the header records the commit. A commit that changes `docs/planning/story-book.md` re-sorts the ready units, and one that calls for an accepted story's run again gives that run a line ([walk](../../standards/structure/workplan-structure/walk.md)).
- **On an owner-queue change:** each path the item holds or releases is updated.
- **When a one-time item is done:** its line is removed.
- **At wrap-up or end:** the summary is added, at no length limit.

A compaction needs no write: the handoff is already current, and the session continues from it (in Claude Code, the `SessionStart` `compact` hook of `.claude/settings.json` points the session back to it).

## Entering a session

The git commands and the probe of these steps run in one [run-git](../roles/orchestrators/run-git.md) run, dispatched once the live handoff is read and before any other run: `git rev-parse --short HEAD`, `git rev-parse --abbrev-ref HEAD` for the active branch, step 3's `git log` where there is a live handoff, then the probe in `orchestrate` or `git status --porcelain --untracked-files=all` in `orchestrate-planning`.

1. Read the role's live handoff, if one exists. Have it moved to `archive/` by the last command of that run (`mv .agent/handoffs/<file> .agent/handoffs/archive/<file>`, or `Move-Item`; [terminal-policy](../terminal-policy/engine.md)) and write a new live handoff named for this entry, carrying over its path lines, waiting routes, payloads, upstream changes, document pass, and `dependency_map` hash. With no live handoff, the walk gives every line.
2. In `orchestrate`, read the probe's report (`node .agent/orchestrate/probe.mts`): for each worktree beneath `worktreeRoot` it reports the worktree's head, whether its committed changes are on the active branch, its uncommitted changes apart from receipts and lockfiles, and the receipts at its root with each one's time and last lines. Each worktree it shows landed, with no changes, and that no path line names is free, and stays in the pool ([units and worktrees](units-and-worktrees.md)).
3. Fold each commit after the handoff's latest commit by the paths it touches (`git log --name-only --format=%H <latest>..HEAD`):
   - a commit that lands a path's files completed that path: its line is removed;
   - a commit, other than that path's own, that touches a path's write set leaves its worktree to be resumed ([units and worktrees](units-and-worktrees.md));
   - a commit that touches a path an open ledger item blocks is added to that item for the owner, and the item stays open;
   - each path a commit opens or releases is walked alone and given a line;
   - in `orchestrate`, the story book is read whatever the commits touch, and the ready units are sorted by it, because a line checked against its worktree can't show that the order of the stories has changed.
4. Before acting on a path, check its line against disk: in `orchestrate`, against the probe's record of its worktree, or a fresh probe of that worktree alone (`node .agent/orchestrate/probe.mts <worktree>`, in a run-git run); in `orchestrate-planning`, against the entry run's `git status` output and the documents its line names.
   - **Held:** its release has not happened. Where it has, the path is walked alone and its next step taken.
   - **Ready:** its worktree's head and uncommitted changes match its line. A path whose worktree is gone, with no unlanded work, takes its next step in a worktree from the pool.
   - **Run in flight:** the session that dispatched the run has ended, so the run has too. Where its worktree holds changes in the run's write set, the worktree is resumed and handed, marked resumed ([roles](../roles.md)), to the same role; where a `run-checks` run's receipts were all written after its dispatch, the path routes from those receipts; otherwise the same run is redispatched. None of these counts against `loopBound`.
5. A line that checks out drives its path's readiness, and no walk runs for it. A line that does not is rebuilt by walking that path alone; where no run in flight and no commit after the handoff's latest commit explains the mismatch, it is recorded as an owner-queue item of kind handoff discrepancy.

The handoff never overrides disk: a line disk contradicts is rebuilt from the walk.
