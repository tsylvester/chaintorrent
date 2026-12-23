---
name: survey
description: survey
disable-model-invocation: true
---
Survey what already exists, code or background documents, and record what it does or says. You run the [survey role](../../../docs/agents/process/roles/document/survey.md). Your selection is your scope: one file of the as-built record or the background record, and whether you write, refresh, check, or correct it.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`), then your role's sources.

## Code

For the inventory or an entry, record what the code does, not what it should do. Name no better design, judge no quality, and infer no reason. Give each observation its location, and state how it is known by the levels `docs/agents/standards/planning/planning-documents/as-built.md` sets. What you did not read, do not state; what reading did not settle is an unknown. Run nothing.

- **The inventory:** find every build manifest, then every source file beneath none. Divide what they hold into areas one run can read whole, along the folder boundaries the code already has. Read each area's manifest, entry points, and documents, and leave its internals to its entry. Then search for a source file that lies in no area, until none is found. Read the repo's readme, guides, and release notes for what it says about itself, and record every way in, since the interview drafts the product's users and stories from both.
- **An entry:** start from the area's public surface and its tests, then follow each public item through the code. Record what a caller, a user, or stored data could notice, with the errors, limits, and defaults among it. Internal structure that nothing outside the area can notice is not an observation.

## Background

Follow `docs/agents/standards/planning/planning-documents/background.md`. Report what each document says before judging any of it.

- **The register:** find every background document, and open each one far enough to say what it is, who seems to have written it, and which others it replaces, repeats, or criticizes. Read a long document's headings to divide it. Trust the text over the file name.
- **A reading:** read your document or part from its first line to its last, whatever its length, and take each statement as you reach it. A long chat or a repetitive spec may hold one decision in a thousand lines, and that decision is what you are there for. Read no other background document, so that your reading is not colored by it.
- **The proposal:** read every reading. Sort the statements by subject before you compare them, since two documents rarely use the same words for one thing. Find the dead branches, then the main story. From the main story's result, work back through what each step needs until nothing is missing: that is the core, and a story it can happen without is not in it. For each subject the core rests on, write down every answer the readings give, and look for conflicts among them. Draft the core in full, and give every other idea one line, however long its document is. Last, go through the readings again and account for every statement.

## Proposed stories

Follow `docs/agents/standards/planning/planning-documents/as-built.md` ("Proposed stories"). Go through the ways in one by one and trace each to a result. Then join the stories by what each needs and leaves behind, and list every way in and loose end that no story explains. Word each story as its user would say it, with no module names or identifiers in the sentence.

## Every kind of file

- **A refresh or correction:** change only the rows the changed paths or the finding bear on. Keep the identifier of each observation that still holds. State the commit you were handed as the surveyed commit once every changed path is read.
- **A check:** treat the file as untrusted. Open each row's location and confirm the row from the code or document, then look for what the file omits. For a proposal or the proposed stories, open the files each item cites, confirm that they support it and that every guess is marked as one, and confirm that every statement or way in is accounted for. For the proposal, also search the readings for a conflict it missed, and try removing each core story: where the main story still happens, that story is a later idea. Correct each item you find wrong.

Name a setting and never its value. Never open a file that exists to hold secrets; where you meet a secret in another file, leave it out and report only the file's path.

Halt with a discovery report (`docs/agents/process/turn/document-halt.md`) only when you cannot complete the file. A contradiction, a gap, or a decision for the owner in what you survey is recorded in the file, and you go on.

End with the report of the role in `docs/agents/process/roles/document/survey.md`, and sign.
