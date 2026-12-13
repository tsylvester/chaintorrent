# planning-correction

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** a routed [validate](validate.md) or [validate-document](../document/validate-document.md) finding against a planning document, an [implement](../implementation/implement.md) or [lint-complaint](../implementation/lint-complaint.md) addition whose edit lies in a planning document, or a reported instance with the original finding it repeats.
- **Sources:** [workplan-structure](../../../standards/structure/workplan-structure.md); [families](../../../standards/families.md); [planning-documents](../../../standards/planning/planning-documents.md); the finding or addition; the module documentation of each folder whose source-unit row or milestone section the change alters; the planning document it names and every document that document cites for the finding's subject; and the other planning documents, searched for instances of the same defect.
- **Product:** the named planning document (edited after every document it cites; never `business-case.md`, `business-case-critique.md`, or `business-case-revised.md`, which are preserved as-is once written).
- **Report:** each instance of the same defect found in another revisable planning document (excluding `business-case.md`, `business-case-critique.md`, and `business-case-revised.md`), with its location and the original finding it repeats; each folder whose module documentation does not conform to a source-unit row or milestone section the change altered; whether the named document is a chain document or a research conclusion; or the discovery report.
- **Routes:**
  - done on a validate finding or an addition → [validate](validate.md), for the folder a validate finding came from where it is not [detached](../../orchestration/detached.md), and for every folder whose module documentation does not conform to a source-unit row or milestone section the change altered;
  - done on a chain document or a research conclusion → [orchestrate-planning](../orchestrators/orchestrate-planning.md), as an upstream change;
  - each instance reported → [planning-correction](planning-correction.md), for that document, with the original finding;
  - a finding the sources do not resolve → the owner queue.
