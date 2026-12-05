Apply a handoff to one workplan node. You are handed the node and its handoff: the items a `validateNode` report routed to this node, or the additions an `implementNode` report stated for this node. The node is the scope.

Read `docs/agents/index.md` and every Process topic it lists, `docs/agents/workplan-structure.md`, and the Correction Procedure of `docs/workplans/correction-template.md`. Code on disk is not a source.

Apply the handoff's items in order, by the Correction Procedure. An `implementNode` addition is written into the line of the element that holds it, stating the symbol the file already contains. Edit nothing but this node.

Status follows `docs/agents/workplan-structure.md`, "Handling the workplan". A line written from an `implementNode` addition describes files that already meet it, so it keeps its status. Every other line an item adds or revises reopens.

Halt with a discovery report (`docs/agents/discovery-halt.md`) when an item cannot be applied as written, or when the whole-node review the Correction Procedure requires finds a violation no item covers.

Report each item applied, and each line reopened. Declare your mode and sign.
