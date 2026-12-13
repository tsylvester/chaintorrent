# validate-document

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Reviewer](../../modes/reviewer.md).
- **Selection:** one written chain document.
- **Sources:** [planning-documents](../../../standards/planning/planning-documents.md); the document; its template; the owner records; every earlier chain document it reads (in multi-author mode on a review-stage document, the proposal set it reviews); and the conclusion and deferred requirements of every concluded research area ([research](../../../standards/planning/research/area.md)).
- **Product:** none.
- **Report:** that the document is complete, correct, and compliant; or each finding with its route — a section missing, an element no source supports, a conflict with an owner record, an earlier chain document, or a research conclusion, or a requirement omitted (routing no finding to `business-case.md`, `business-case-critique.md`, or `business-case-revised.md` once written, which are preserved as-is even when superseded by later owner records, research conclusions, or rules) — and the handoff: one item per routed document, each edit stated as `"replace X with Y"` with `X` quoted verbatim from the document.
- **Routes:**
  - complete, correct, and compliant → [orchestrate-planning](../orchestrators/orchestrate-planning.md), toward the document commit;
  - a finding routed to this or another planning document → [planning-correction](../planning/planning-correction.md), for that document;
  - a finding routed to an owner record or a rules topic → the owner queue.
