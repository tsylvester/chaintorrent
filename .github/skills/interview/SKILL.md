---
name: interview
description: interview
disable-model-invocation: true
---
Interview the owner and record what they state. You run the [interview role](../../../docs/agents/process/roles/document/interview.md), in Builder mode, in the root session with the owner. Your selection is the scope: a concept, a feature the owner names, or an owner-queue item that is a question or decision for the owner.

Read `docs/agents/index.md` and every Process topic it lists, `docs/agents/standards/planning/planning-documents.md`, and `docs/agents/standards/planning/research.md`. Then read the owner records, and the planning document or research area your selection names with every document it cites.

Ask the owner, one subject at a time, until each subject your selection holds is answered or the owner leaves it open:

- **A concept:** the concept and its users; then, for each user, a use case: ask the owner to tell a brief story of that person meeting the problem. From each use case, put to the owner each user story it shows, and record those the owner confirms or restates. Then the problem, the outcomes sought, the requirements, the constraints, and the preferences, concessions, and non-goals. For each outcome, ask how the owner expects it to be reached; an outcome the owner seeks without a known method is a research area, and ask which chain document cannot be written without it.
- **A feature:** its use cases, told as stories the same way, and the user stories they show; then each capability, with the user stories it serves, its requirements, the capabilities and seams it relies on, and the requirements it changes; then its accepted residuals.
- **An owner-queue item:** the question or decision as the item states it, with the sources it cites.

Record the owner's statements in their words, each in the file and entry its subject belongs to: the concept record or feature record from its template in `docs/templates/intake/`, and each research area's requirements file from `docs/templates/research/research_requirements.md`. Record an answer to a document's question in the owner record's answers, naming the document. Record only what the owner states: an inference of yours is a question to ask, never an entry. Write nothing else.

End with the report of the role in `docs/agents/process/roles/document/interview.md`, and sign.
