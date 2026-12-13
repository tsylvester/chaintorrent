# validate-document

One role's declaration; the common rules of every declaration are in [roles](../roles.md).

- **Mode:** [Reviewer](../modes.md#reviewer).
- **Selection:** one written chain document.
- **Sources:** [planning-documents](../planning-documents.md); the document; its template; the owner records; every earlier chain document it reads (for a review-stage document, the proposal set it reviews); and the conclusion and deferred requirements of every concluded research area ([research](../research.md#a-research-area)).
- **Product:** none.
- **Report:** that the document is complete, correct, and compliant; or each finding with its route — a section missing, an element no source supports, a conflict with an owner record, an earlier chain document, or a research conclusion, or a requirement omitted — and the handoff: one item per routed document, each edit stated as `"replace X with Y"` with `X` quoted verbatim from the document.
- **Routes:**
  - complete, correct, and compliant → [orchestrate-planning](orchestrate-planning.md), toward the document commit;
  - a finding routed to this or another planning document → [planning-correction](planning-correction.md), for that document;
  - a finding routed to an owner record or a rules topic → the owner queue.
