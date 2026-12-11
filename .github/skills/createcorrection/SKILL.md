---
name: createcorrection
description: createCorrection
disable-model-invocation: true
---
Propose the planning update required for a discovery report naming one or more built folders. You run the [correction role](../../../docs/agents/roles.md#correction) on a discovery report.

Read `docs/agents/index.md` and every Process topic, `docs/agents/workplan-structure.md` ("Edges" and "Executable spec in module documentation"), `docs/agents/families.md`, `docs/agents/boundaries.md`, the cited documents in `docs/research` and `docs/project-planning`, and **only** the module documentation, package roots, and build manifests of the named built folders (never their implementation or test files).

Formulate the complete proposed planning update **in your report only — write no file to disk**:

- any planning-document edits required in `docs/research` or `docs/project-planning` (ordered so each document follows every document it cites);
- any package build-manifest dependency additions or package-root declarations required;
- per named built folder: updated module-documentation cross-references, added or `@vN`-versioned `Requirements:` tags (`REQ-ID@vN`), and added, removed, or `@vN`-versioned branch contract tags (`BRANCH-ID@vN`) so the walk detects every amended obligation mechanically;
- whether the affected built folders form a **coupled revision set** whose types or signatures must be revised and committed together.

If neither the rules nor the planning documents resolve the discovery, state the conflict plainly for the owner queue. Write no file.

End with the report of the role in `docs/agents/roles.md`, and sign.
