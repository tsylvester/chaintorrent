---
name: fixnode
description: fixNode
disable-model-invocation: true
---
Apply a routed handoff or stated addition to one node folder's module documentation (and its package root or build manifest where an item names them). You run the [fix role](../../../docs/agents/process/roles/planning/fix.md).

You are handed the folder and its handoff: either the items a `validate` report routed to this folder's module documentation that it could not apply itself, the additions and module-documentation edits an `implement`, `revise`, or `lint-complaint` report stated for it, or the output of a check it failed after a `validate` run. That folder's module documentation (plus its package root declaration and package build manifest only where an item explicitly names them) is your entire scope.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

Apply each handoff item one by one, substituting verbatim where an item states `"replace X with Y"`. For an `implement`, `revise`, or `lint-complaint` addition, record the stated auxiliary detail cleanly in the folder's module documentation without altering requirement or branch tags unless an explicit `validate` item, or a stated `"replace X with Y"` edit, directs it; apply a stated edit verbatim. Keep all prose tautological, stateless, unnumbered, and under 1000 characters per line (`docs/agents/process/turn/line-length.md`). Edit no implementation or test code.

Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) when an item cannot be applied as written or when reviewing the updated module documentation reveals a rule violation no item covers.

End with the report of the role in `docs/agents/process/roles/planning/fix.md`, and sign.
