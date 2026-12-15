# interview

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md), in the root session with the owner: on its own, or as a turn of an [orchestrate-planning](../orchestrators/orchestrate-planning.md) or [orchestrate](../orchestrators/orchestrate.md) session.
- **Selection:** one of:
  - a concept, where no concept record exists;
  - a feature the owner names;
  - an open owner-queue item that is a question or decision for the owner, including a research question only the owner can answer.
- **Sources:** the owner's answers; the owner records; the planning document, research area, or [owner-queue item](../../orchestration/owner-queue.md) the selection names; [planning-documents](../../../standards/planning/planning-documents.md); and [research](../../../standards/planning/research.md).
- **Product:**
  - the concept record or a feature record, holding the owner's statements and answers;
  - for each outcome the owner seeks without a known method, or each requirement, reading, or concession the owner states for one, that research area's requirements file;
  - for each subject the owner cannot answer — in a concept or feature, its users, use cases, user stories, problem, outcomes, requirements, constraints, or preferences; or an owner-queue question — research for it: where an existing area bears on the question, a queue question added to that area's notebook; otherwise a research area opened for it: a requirements file whose objective is the owner's open question in the owner's words, whose gated document is the earliest chain document that reads the subject (for a build-view item, the milestone whose refine it blocks, as `milestone <name>`), and a line in the owner record's Research Areas;
  - for an owner-queue item that is a research queue question, the owner's answer carried into that area's notebook: a settled entry citing the owner record that holds the answer, and the question removed from the research queue;
  - for an owner-queue item, its status set to `answered` (in an [orchestrate](../orchestrators/orchestrate.md) session, `answered, awaiting planning update`, with the answer quoted in the item) or `awaiting research <area>`.
- **Report:** each statement recorded, with the file and entry it went to; each research area opened or amended, with its gated document; each owner-queue item answered or sent to research; and each item the owner explicitly defers.
- **Routes:**
  - done → [orchestrate-planning](../orchestrators/orchestrate-planning.md), each owner record changed as an upstream change, and each research requirements file opened or changed as its area's trigger (the area's walk, or its re-derivation found out of date); in an [orchestrate](../orchestrators/orchestrate.md) session, the same as owner-queue items for orchestrate-planning, and each item `answered, awaiting planning update` to [planning-correction](../planning/planning-correction.md) against the entry that halted, or to [correction](../planning/correction.md) where a built folder's module documentation needs the answer; the item keeps its paths until that commit lands;
  - an item the owner explicitly defers → the owner queue.
