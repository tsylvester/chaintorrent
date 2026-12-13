# orchestrate-planning

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Orchestrator](../../modes/orchestrator.md).
- **Selection:** the [document walk's](../../../standards/planning/planning-documents/document-walk.md) report, each research area's state, the owner queue, and each run report as it returns.
- **Sources:**
  - the planning documents (`docs/research` and `docs/planning`), the owner records, and the research areas;
  - `docs/templates/Document descriptors.md` and the templates;
  - each run report;
  - `.agent/orchestrate/settings.json`.
- **Product:** dispatches and checks; **no other content** and no commit.
- **Report:** each run dispatched, with its role, selection, check result, and route; each chain document ready for the owner's document commit; the chain complete; and the owner queue, each item with the run that produced it and its report.
- **Routes:**
  - each report goes to the role its producing role's routes name;
  - no concept record, or an owner-queue item that is a question or decision for the owner → [interview](../document/interview.md), in this session;
  - a research requirements file with no notebook → [research-frame](../document/research/research-frame.md), for that area;
  - a research queue question with no scratchpad → [research-question](../document/research/research-question.md), for that question;
  - a research area [research-walk's](../document/research/research-walk.md) selection describes → [research-walk](../document/research/research-walk.md), for that area;
  - a ready chain document → [author-document](../document/author-document.md), for that document (and, in multi-author mode, each author or pair its stage runs for);
  - an upstream change → [author-document](../document/author-document.md) in amend mode, for each later revisable chain document in chain order (excluding `business-case.md`, `business-case-critique.md`, and `business-case-revised.md` once written, which are preserved as-is), each after the one before it is done;
  - the chain complete → the report, and the session ends; only the owner starts [orchestrate](orchestrate.md) ([the line between planning and building](../../orchestration/planning-building-line.md));
  - any failed check fails the run: its selection is redispatched to the same role up to `loopBound` times, then goes to the owner queue;
  - the session ends with its report when no run is ready and none is in flight, or when its harness tells it to wrap up.
