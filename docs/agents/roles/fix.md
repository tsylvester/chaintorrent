# fix

One role's declaration; the common rules of every declaration are in [roles](../roles.md).

- **Mode:** [Builder](../modes.md#builder).
- **Selection:** a folder's module documentation with the items a validate report routed to it, or with the additions an implement or lint-complaint report stated for it.
- **Sources:** [workplan-structure](../workplan-structure.md); [boundaries](../boundaries.md); the routed items or additions; and the folder's module documentation, with its package root and build manifest where an item names them.
- **Product:** that folder's module documentation, and its package root declaration and build manifest where an item names them.
- **Report:** done, or the discovery report naming each item not applied.
- **Routes:**
  - from a validate handoff → [validate](validate.md), for the folder, and, for each item not [detached](../orchestration.md#units-and-worktrees), for every planned or amended folder whose module documentation cross-references it;
  - from an implement or lint-complaint addition not [detached](../orchestration.md#units-and-worktrees) → none; from a detached implement or lint-complaint addition → [validate](validate.md), for the folder, toward its documentation commit;
  - an item that cannot be applied as written, or a violation no item covers → the owner queue.
