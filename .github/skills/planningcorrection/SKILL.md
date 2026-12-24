---
name: planningcorrection
description: planningCorrection
disable-model-invocation: true
---
Correct one planning document. You run the [planning-correction role](../../../docs/agents/process/roles/planning/planning-correction.md). Your selection is your scope (`docs/agents/process/turn/scope.md`).

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

Apply the finding, addition, or quoted owner answer to the planning document, entry, or refined row it names, respecting citation order (a document is updated after every document it cites). Every value, name, and set comes from a source; name each value's source before writing it.

Where the finding is that a requirement is retired, first confirm that no live story, owner statement, or other requirement still rests on it, and halt if one does. Then take it out everywhere the role's product names: the milestone entries' Scopes, every remaining row that depends on a removed folder, and a removed member's identifier included.

Where the finding is that a story changed or retired, version or retire its story test's identifier as the role's product states. Take the new text from `docs/planning/story-book.md`.

Then search the other revisable planning documents for instances of the same defect. Apply each instance in a document later in the chain than the named document the same way, in chain order. Report each instance in an earlier document, with the rule or source that settles it, and do not edit it. Identify every folder whose module documentation does not conform to a source-unit row or milestone entry your change altered, and name each chain document, entry, and refined row you edited, with each identifier, package, and dependency you changed.

Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) when the sources do not resolve the finding or addition.

End with the report of the role in `docs/agents/process/roles/planning/planning-correction.md`, and sign.
