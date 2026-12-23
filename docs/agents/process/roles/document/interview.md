# interview

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md), in the root session with the owner: on its own, or as a turn of an [orchestrate-planning](../orchestrators/orchestrate-planning.md) or [orchestrate](../orchestrators/orchestrate.md) session.
- **Selection:** one of:
  - a concept, where no concept record exists;
  - a feature the owner names;
  - one or more stories the owner adds, changes, reorders, or retires, taken together;
  - a report from a user of the product that the owner passes on;
  - the [proposals](../../../standards/planning/planning-documents/owner-records.md) the owner has not answered, all of them or the group they name;
  - an open owner-queue item that is a question or decision for the owner, including a research question only the owner can answer.
- **Sources:** the owner's answers; the owner records; the [as-built record](../../../standards/planning/planning-documents/as-built.md) and the [background record](../../../standards/planning/planning-documents/background.md) where one exists; a document the owner points to during the interview; the planning document, research area, or [owner-queue item](../../orchestration/owner-queue.md) the selection names; [planning-documents](../../../standards/planning/planning-documents.md); and [research](../../../standards/planning/research.md).
- **Product:**
  - the concept record or a feature record, holding the owner's statements and answers;
  - where either record exists, the concept record filled from its proposals, holding only what the owner accepts or revises, with each answer: the stories the product already serves and their rulings on its behavior among it ([owner records](../../../standards/planning/planning-documents/owner-records.md));
  - for a story's run put to the owner, its **Accepted** entry in the record that holds the story ([owner records](../../../standards/planning/planning-documents/owner-records.md)), holding the date and the commit the owner tried, with the item set to `answered`; or, where the owner rejects it, an empty **Accepted** entry and the owner's reason, quoted in the item, with each requirement identifier it bears on;
  - for a user's report, the same rejection where the product doesn't do what a story states; otherwise the story change the owner decides on, or the owner's statement that there is none;
  - for a retired story, the story and each requirement only it rested on marked retired, and the owner's statement of what becomes of anything it made that someone still holds;
  - for each outcome the owner seeks without a known method, or each requirement, reading, or concession the owner states for one, that research area's requirements file;
  - for each subject the owner cannot answer — in a concept or feature, its users, use cases, user stories, problem, outcomes, requirements, constraints, or preferences; or an owner-queue question — research for it: where an existing area bears on the question, a queue question added to that area's notebook; otherwise a research area opened for it: a requirements file whose objective is the owner's open question in the owner's words, whose gated document is the earliest chain document that reads the subject (for a build-view item, the milestone whose refine it blocks, as `milestone <name>`), and a line in the owner record's Research Areas;
  - for an owner-queue item that is a research queue question, the owner's answer carried into that area's notebook: a settled entry citing the owner record that holds the answer, and the question removed from the research queue;
  - for any other owner-queue item, its status set to `answered` (in an [orchestrate](../orchestrators/orchestrate.md) session, `answered, awaiting planning update`, with the answer quoted in the item) or `awaiting research <area>`.
- **Report:** each statement recorded, with the file and entry it went to; each story accepted, rejected, added, changed, reordered, or retired; each research area opened or amended, with its gated document; each owner-queue item answered or sent to research; each area of the as-built inventory that a story the owner wants added or changed bears on; the count of proposals answered and still proposed; each document the owner pointed to that waits to be read; and each item the owner explicitly defers.
- **Routes:**
  - done → [orchestrate-planning](../orchestrators/orchestrate-planning.md), each owner record changed as an upstream change, and each research requirements file opened or changed as its area's trigger (the area's walk, or its re-derivation found out of date); in an [orchestrate](../orchestrators/orchestrate.md) session, the same as owner-queue items for orchestrate-planning, and each item `answered, awaiting planning update` to [planning-correction](../planning/planning-correction.md) against the entry that halted, or to [correction](../planning/correction.md) where a built folder's module documentation needs the answer; the item keeps its paths until that commit lands;
  - an as-built area reported → [orchestrate-planning](../orchestrators/orchestrate-planning.md), for its [survey](survey.md);
  - a document the owner pointed to and this turn did not read, or a proposal answered *misread* → [orchestrate-planning](../orchestrators/orchestrate-planning.md), for its [survey](survey.md);
  - a story accepted → [orchestrate](../orchestrators/orchestrate.md), its item resolved at the ledger commit that holds the owner record; it is no upstream change ([document walk](../../../standards/planning/planning-documents/document-walk.md));
  - a story rejected, or a user's report that rejects one → the owner queue, as an item of kind rejected story, for [correction](../planning/correction.md) in an [orchestrate](../orchestrators/orchestrate.md) session; where the owner changes the story or a requirement instead, the changed record as an upstream change alone;
  - an item the owner explicitly defers → the owner queue.
