# The line between planning and building

Part of [Orchestration](../orchestration.md).

The document view and the work inside the application are separate sessions, and only the owner moves from one to the other. An [orchestrate](../roles/orchestrators/orchestrate.md) session starts only when the owner starts it. A complete chain of planning documents, a validated document, a concluded research area, a run report, or an owner's answer in an interview is never an instruction to begin it. No agent in the document view dispatches a role of the planning or implementation view, starts an orchestrate session, or writes inside the application: an [orchestrate-planning](../roles/orchestrators/orchestrate-planning.md) session ends with its report when the chain is complete.

Keeping the written chain documents in step with the build is part of building. The [orchestrate role](../roles/orchestrators/orchestrate.md) amends them in its own session, in a [document pass](../../standards/planning/planning-documents/document-walk.md#the-document-pass), and crosses no line.

Other work one view finds for the other crosses the line only through the [owner queue ledger](owner-queue.md): a change to a research conclusion or the as-built record, a story change, or research an owner's unanswered question needs, and a planning change to an entry or refined row the build view owns, is written there as an item naming what it blocks, and the other view's session takes it up when the owner starts that session. An owner's answer given in an [interview](../roles/document/interview.md) turn of an [orchestrate](../roles/orchestrators/orchestrate.md) session is the owner's own statement and crosses no line.
