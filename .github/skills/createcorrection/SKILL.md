---
name: createcorrection
description: createCorrection
disable-model-invocation: true
---
Propose the planning update required for a discovery report naming one or more built folders. You run the [correction role](../../../docs/agents/process/roles/planning/correction.md) on a discovery report.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`), never the named folders' implementation or test files.

Formulate the complete proposed planning update **in your report only — write no file to disk**; the orchestrator writes it into the owner-queue item the owner reviews (`docs/agents/process/orchestration/owner-queue.md`):

- any planning-document edits required in `docs/planning` (ordered so each document follows every document it cites), and any change a research-area file in `docs/research` needs, for `research-walk`;
- any package build-manifest dependency additions or package-root declarations required;
- per named built folder: updated module-documentation cross-references, added or `@vN`-versioned `Requirements:` tags (`REQ-ID@vN`), and added, removed, or `@vN`-versioned branch contract tags (`BRANCH-ID@vN`) so the walk detects every amended obligation mechanically;
- whether the affected built folders form a **coupled revision set** whose types or signatures must be revised and committed together.

If neither the rules nor the planning documents resolve the discovery, state the conflict plainly for the owner queue. Write no file.

End with the report of the role in `docs/agents/process/roles/planning/correction.md`, and sign.
