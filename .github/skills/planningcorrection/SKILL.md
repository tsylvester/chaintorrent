---
name: planningcorrection
description: planningCorrection
disable-model-invocation: true
---
Correct one planning document. You run the [planning-correction role](../../../docs/agents/process/roles/planning/planning-correction.md); you are handed its selection: a routed `validate` or `validate-document` finding against a planning document, an `implement` or `lint-complaint` addition whose edit lies in a planning document, or a reported instance with the original finding it repeats. The named planning document is the scope.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

Apply the finding or addition to the named planning document (never `business-case.md`, `business-case-critique.md`, or `business-case-revised.md`, which are preserved as-is once written), respecting citation order (`docs/research` precedes `docs/planning`, and within each layer a document is updated after every document it cites). Every value, name, and set comes from a source; name each value's source before writing it. Edit nothing but the named planning document.

Then search the other revisable planning documents (excluding `business-case.md`, `business-case-critique.md`, and `business-case-revised.md`) for instances of the same defect. Edit none of them; report each instance with its location and the original finding it repeats, and identify every folder whose module documentation does not conform to a source-unit row or milestone section your change altered, so `orchestrate` routes them to `validate`. Where the named document is a chain document or a research conclusion, identify it as an upstream change so `orchestrate-planning` walks it through every later revisable chain document.

Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) when the sources do not resolve the finding or addition.

End with the report of the role in `docs/agents/process/roles/planning/planning-correction.md`, and sign.
