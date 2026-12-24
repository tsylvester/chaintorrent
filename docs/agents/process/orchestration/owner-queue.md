# The owner queue ledger

Part of [Orchestration](../orchestration.md).

The owner queue is a ledger on disk: one file per item at `docs/owner-queue/<id>.md`, where `<id>` is a kebab-case name for the item. It holds everything that waits on the owner, in both views, and it is how such an item crosses a session end and the [line between planning and building](planning-building-line.md). A route "to the owner queue" anywhere in these topics writes an item here.

## An item

Each item states:

- **Kind:** a question; a decision, a story's run awaiting acceptance among them; a rejected story, with the owner's reason and the requirement identifiers it bears on; a discovery report; a proposed correction; a live adapter drift; a published advisory against a dependency; an upstream change to the chain documents (a held finding, a stale chain document, or a pending loop pass), which waits on no answer and is taken by the next session of either orchestrator; a finding against a build-view entry (a linked-out entry or refined row a planning change would alter); a handoff discrepancy; a `loopBound` exhausted; or an item the owner deferred.
- **Source:** the run and its role and selection, with its report quoted verbatim; each [validate-discovery](../roles/planning/validate-discovery.md) verdict on it, with that run; and, for a discovery that arose from a released correction, that correction's item, whose text is quoted where it has been deleted.
- **Blocks:** each unit, document, research area, or path the item holds.
- **Status:** `open`; `released` (a proposed correction the owner or a [validate-discovery](../roles/planning/validate-discovery.md) run has released, naming which); `answered`; `answered, awaiting planning update` (a build-view answer, quoted in the item, not yet carried into the entry or folder that halted); or `awaiting research <area>`.
- **Resolution:** what resolved it, once resolved.

## Writing it

- The orchestrator ([orchestrate](../roles/orchestrators/orchestrate.md) or [orchestrate-planning](../roles/orchestrators/orchestrate-planning.md)) creates an item for each route to the owner queue, and amends an item as its status changes or a later commit bears on what it blocks. This, with the [handoff](handoff.md), is the one exception to the orchestrator authoring no content ([Orchestrator mode](../modes/orchestrator.md)).
- The owner may edit any item, and releases a proposed correction by setting its status to `released`.
- In an [orchestrate](../roles/orchestrators/orchestrate.md) session, a discovery report or proposed correction goes to [validate-discovery](../roles/planning/validate-discovery.md) before the owner is asked about it, and a *validated* verdict releases it. The owner alone releases an [adopted change](../../standards/structure/workplan-structure/adopted.md) or the correction a rejected story takes. The owner may release an item without waiting for its verdict, or take back a release not yet applied by setting the item to `open`; it then waits for the owner.
- An [orchestrate](../roles/orchestrators/orchestrate.md) session writes no item for a planning-document realignment the rules and sources settle: its [document pass](../../standards/planning/planning-documents/document-walk.md#the-document-pass) makes it.
- An item is deleted when it is resolved. [orchestrate](../roles/orchestrators/orchestrate.md) deletes it in the commit that resolves it, with its resolution stated in that commit's message. [orchestrate-planning](../roles/orchestrators/orchestrate-planning.md), which makes no commit, deletes it on disk (the path-scoped `rm` or `Remove-Item` for an uncommitted item, `git rm --` in a [run-git](../roles/orchestrators/run-git.md) run for a committed one; [terminal-policy](../terminal-policy/engine.md)) and states its resolution in its report, so the owner's next document commit carries the deletion. An item is never deleted to clear the queue.

## Reading it

- The walk still derives readiness from the committed graph and the planning documents. The ledger adds one rule: a path an open item names under **Blocks** is held while that item is open or `answered, awaiting planning update`. A `released` correction is ready for [correction](../roles/planning/correction.md), which applies the item's proposed update, or, where it proposes an [adopted change](../../standards/structure/workplan-structure/adopted.md), for [amend-adopted](../roles/implementation/amend-adopted.md).
- When a path would be ready but for an open item that is a question or decision, the orchestrator asks the owner, with an in-turn question while every other run continues, whether they want to answer it now. An answer is taken as an [interview](../roles/document/interview.md) turn.
- A story's run awaiting acceptance blocks only what the answer could change: each unstarted unit, outside the story, whose source-unit row cites a requirement identifier that the story book lists under the story's **Requirements tested** and under no accepted story's. A [held addition](../../standards/structure/workplan-structure/walk.md) waits for the acceptance itself, whether or not the item exists yet. An acceptance needs no planning update, so its item goes to `answered` and resolves at the ledger commit that holds the owner record.
- A question a [landing check](units-and-worktrees.md) raised needs no planning update: it resolves once the owner has dealt with the files it names and the check passes for its unit.
- When the owner answers any other question or decision in an [orchestrate](../roles/orchestrators/orchestrate.md) session, the item becomes `answered, awaiting planning update`, and orchestrate routes it to [planning-correction](../roles/planning/planning-correction.md) or [correction](../roles/planning/correction.md); it resolves, and releases its paths, when that commit lands. The halted unit's sources never include the owner records, so a released path before that commit would halt again.
- When the owner cannot answer it, the interview turn opens a research question for it, as [interview](../roles/document/interview.md) states, and the item's status becomes `awaiting research <area>`. The item resolves when that area concludes, in whichever session that happens.
