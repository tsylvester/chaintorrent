# The handoff

Part of [Orchestration](../orchestration.md).

An orchestrator session's handoff is a file on disk that carries the state disk cannot rebuild from one session, or one compaction, to the next.

## Address

- The live handoff is `.agent/handoffs/<role>@<entry sha>.md`, named for its entry point: the orchestrator role (`orchestrate` or `orchestrate-planning`) and the short identifier of `HEAD` when the session entered (`git rev-parse --short HEAD`). Each role has at most one live handoff.
- Prior handoffs live in `.agent/handoffs/archive/`.
- Writing the handoff, with the [owner queue ledger](owner-queue.md), is the one exception to the orchestrator authoring no content ([Orchestrator mode](../modes/orchestrator.md)).

## What it holds

The handoff holds only what disk cannot rebuild. Commits, worktrees, receipts, and the ledger are on disk, and the walk recovers them. The handoff holds:

- its **entry state** and its **exit state**, each a commit identifier and the four lists below;
- each run in flight: its role, its selection, its worktree, and the commit it was dispatched from;
- each redispatch count against `loopBound`, by selection;
- each route waiting on a commit: a [detached](detached.md) route, a cross-reference validation waiting on the commit that holds its edit ([roles](../roles.md)), or a pending test held for another folder's correction;
- each report payload in transit to its next run, such as a [validate](../roles/planning/validate.md) item for [fix](../roles/planning/fix.md);
- for [orchestrate-planning](../roles/orchestrators/orchestrate-planning.md), the content hash of the regenerated `dependency_map` each loop pass began with, where the owner has not committed it ([document walk](../../standards/planning/planning-documents/document-walk.md));
- at wrap-up, a summary for the next session of what completed and what is ready next.

Runs that are ready but held by the concurrency cap are not recorded: the walk rebuilds them from disk in the same order, and those carrying a report payload are already its payloads in transit.

## When it is written

The orchestrator writes a draft of the exit state at these signals, and at no others:

- **After a compaction.** Where the harness reports compaction (in Claude Code, the `PreCompact` and `SessionStart` `compact` hooks of `.claude/settings.json`), the compaction summary carries the in-memory state the handoff holds, and the session's first act after it is to write the draft from that summary and validate it against disk.
- **At a milestone boundary:** when the walk first finds every folder of a milestone done, and when [refine](../roles/planning/refine.md) is dispatched for a milestone.
- **At a ledger change:** when an owner-queue item is created or resolved.
- **Every `handoffEveryCommits` commits** since the last draft (`.agent/orchestrate/settings.json`), for a harness with no compaction hook.
- **At wrap-up or end**, with the summary for the next session, at no length limit.

## Entering a session

On entry, the orchestrator reads its role's live handoff, if one exists, and validates its exit state against disk:

- The exit commit exists and is an ancestor of `HEAD` (`git merge-base --is-ancestor <exit> HEAD`). `HEAD` need not equal it: commits made after it are expected.
- Each commit in `<exit>..HEAD` is folded into the state walk by the paths it touches (`git log --name-only --format=%H <exit>..HEAD`):
  - a commit that lands an in-flight unit's files completed that unit: its in-flight claim is dropped and the walk takes it from the commit;
  - a commit, other than that unit's own, that touches an in-flight unit's write set leaves its worktree to be resumed ([units and worktrees](units-and-worktrees.md));
  - a commit that touches a path an open ledger item blocks is added to that item for the owner, and the item stays open;
  - any other commit changes nothing in the handoff, and the walk absorbs it.
- Each worktree the handoff names exists. Work a run added after the draft is expected; the worktree is resumed ([units and worktrees](units-and-worktrees.md)).
- The open ledger items match the handoff's, apart from what a commit in `<exit>..HEAD` explains.

Where the handoff is valid, the orchestrator moves it to `archive/` (`mv .agent/handoffs/<file> .agent/handoffs/archive/<file>`, or `Move-Item`; [terminal-policy](../terminal-policy/engine.md)) and writes a new live handoff named for its own entry point, whose entry state is the validated exit state. Where it is invalid — the exit commit is missing or is not an ancestor of `HEAD`, a named worktree is missing, or the ledger differs in a way no later commit explains — it moves it to `archive/` unchanged, takes its entry state from the walk alone, and records the discrepancy as an owner-queue item.

The handoff never drives readiness. It is checked against the walk and never substituted for it.
