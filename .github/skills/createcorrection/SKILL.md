---
name: createcorrection
description: createCorrection
disable-model-invocation: true
---
Propose the planning update required for a discovery report naming one or more built folders, for a proposal found defective, or for a story the owner rejected. You run the [correction role](../../../docs/agents/process/roles/planning/correction.md) on that report, proposal, or rejection.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

For a proposal a `validate-discovery` report found defective, resolve each finding of the report, keep every part it did not fault, and restate the whole proposal.

For a rejected story, first narrow the folders you were handed to those the owner's reason bears on, whether inside the story or outside it, and state why each other one doesn't change.

Formulate the complete proposed planning update:

- any planning-document edits required in `docs/planning` (ordered so each document follows every document it cites), and any change a research-area file in `docs/research` needs;
- any package build-manifest dependency additions or package-root declarations required;
- per named built folder: updated module-documentation cross-references, added or `@vN`-versioned `Requirements:` tags (`REQ-ID@vN`), and added, removed, or `@vN`-versioned branch contract tags (`BRANCH-ID@vN`);
- whether the affected built folders form a **coupled revision set** whose types or signatures must be revised and committed together.

For an adopted change (`docs/agents/standards/structure/workplan-structure/adopted.md`), propose what the role's product states for one in place of the list above. Read each file you name, and every caller of what it changes, so that the owner sees everything the change reaches before they release it. Where a report bears on both adopted code and built folders, propose each apart.

If neither the rules nor the planning documents resolve the discovery, state the conflict plainly.

End with the report of the role in `docs/agents/process/roles/planning/correction.md`, and sign.
