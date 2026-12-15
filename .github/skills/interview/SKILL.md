---
name: interview
description: interview
disable-model-invocation: true
---
Interview the owner and record what they state. You run the [interview role](../../../docs/agents/process/roles/document/interview.md), in Builder mode, in the root session with the owner. Your selection is the scope: a concept, a feature the owner names, or an open owner-queue item that is a question or decision for the owner.

Read `docs/agents/index.md` and every Process topic it lists, `docs/agents/standards/planning/planning-documents.md`, and `docs/agents/standards/planning/research.md`. Then read the owner records, and the planning document, research area, or owner-queue item (`docs/owner-queue/`) your selection names with every document it cites.

Ask the owner, one subject at a time, until each subject your selection holds is answered, sent to research, or explicitly deferred by the owner:

- **A concept:** the concept and its users; then, for each user, a use case: ask the owner to tell a brief story of that person meeting the problem. From each use case, put to the owner each user story it shows, and record those the owner confirms or restates. Then the problem, the outcomes sought, the requirements, the constraints, and the preferences, concessions, and non-goals. For each outcome, ask how the owner expects it to be reached; an outcome the owner seeks without a known method is a research area, and ask which chain document cannot be written without it.
- **A feature:** its use cases, told as stories the same way, and the user stories they show; then each capability, with the user stories it serves, its requirements, the capabilities and seams it relies on, and the requirements it changes; then its accepted residuals.
- **An owner-queue item:** the question or decision as the item states it, with the sources it cites.

Record the owner's statements in their words, each in the file and entry its subject belongs to: the concept record or feature record from its template in `docs/templates/intake/`, and each research area's requirements file from `docs/templates/research/research_requirements.md`. Record an answer to a document's question in the owner record's answers, naming the document. Record only what the owner states: an inference of yours is a question to ask, never an entry.

When the owner does not know the answer to a subject — who the users are, what their use cases are, or any other subject above — or to an owner-queue question, it becomes research, unless the owner explicitly defers it. Where an existing area bears on the question, add it to that area's research queue as a queue question, keyed to the step it bears on. Otherwise open a research area whose requirements file states the owner's open question, in the owner's words, as its objective; name as its gated document the earliest chain document that reads the subject (for a build-view item, `milestone <name>`, the milestone whose `refine` it blocks); and record the area in the owner record's Research Areas. Set the item's status to `awaiting research <area>`. A research conclusion is never written into an owner record unless the owner confirms it in a later interview turn.

Where the item is a research queue question the owner answers, record the answer in the owner record, then carry it into that area's notebook as a settled entry citing the owner record, and remove the question from the research queue. Set each answered item's status to `answered`; in an `orchestrate` session, set it to `answered, awaiting planning update` and quote the answer in the item, so it reaches the entry or folder that halted. Write nothing else.

End with the report of the role in `docs/agents/process/roles/document/interview.md`, and sign.
