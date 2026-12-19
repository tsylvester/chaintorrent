# fix

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** a folder's module documentation with the items a validate report routed to it, with the additions and module-documentation edits an implement, revise, or lint-complaint report stated for it, or with the output of a check it failed after a validate run on a planned or amended folder.
- **Sources:** [workplan-structure](../../../standards/structure/workplan-structure.md); [boundaries](../../../standards/structure/boundaries.md); the routed items or additions; and the folder's module documentation, with its package root and build manifest where an item names them.
- **Product:** that folder's module documentation, and its package root declaration and build manifest where an item names them.
- **Report:** done, or the discovery report naming each item not applied.
- **Routes:**
  - from a validate handoff or a failed check after a validate run → [validate](validate.md): a follow-up validation for the folder, handed that validate report, and, for each item not [detached](../../orchestration/detached.md), a cross-reference validation, handed that item, for every planned or amended folder whose module documentation cross-references it;
  - from an implement, revise, or lint-complaint addition or edit not [detached](../../orchestration/detached.md) → none; from a detached one → [validate](validate.md), for the folder, toward its documentation commit;
  - an item that cannot be applied as written, or a violation no item covers → the owner queue.
