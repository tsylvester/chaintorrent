---
name: planningcorrection
description: planningCorrection
disable-model-invocation: true
---
Correct one planning document. You run the [planning-correction role](../../../docs/agents/process/roles/planning/planning-correction.md); you are handed its selection: a routed `validate` or `validate-document` finding against a planning document that its reporting run could not apply itself; an `implement` or `lint-complaint` addition whose edit lies in a planning document; or an owner-queue item (`docs/owner-queue/`) of kind finding against a build-view entry, or `answered, awaiting planning update`, whose finding or quoted answer you carry into the entry or refined row it names. The named planning document, and each later revisable planning document holding an instance of the same defect, is the scope.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

Apply the finding or addition to the named planning document, respecting citation order (a document is updated after every document it cites). Every value, name, and set comes from a source; name each value's source before writing it. Never edit `business-case.md`, `business-case-critique.md`, or `business-case-revised.md`, which are preserved as-is once written; never edit a research conclusion or other research-area file (`docs/research`): report a change one needs, for `research-walk`; and where the finding lies in a section a parent document links out to an entry (`docs/agents/standards/planning/planning-documents/authoring.md`, "Move and link"), edit the entry, not the parent.

Then search the other revisable planning documents for instances of the same defect. Apply each instance in a document later in the chain than the named document the same way, in chain order. Edit no instance in an earlier document: report each with its location and the original finding it repeats. Identify every folder whose module documentation does not conform to a source-unit row or milestone entry your change altered, so `orchestrate` routes them to `validate`, and name each chain document you edited, so it is validated again and walked as an upstream change.

Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) when the sources do not resolve the finding or addition.

End with the report of the role in `docs/agents/process/roles/planning/planning-correction.md`, and sign.
