---
name: validatenode
description: validateNode
disable-model-invocation: true
---
Validate one planned, amended, or built node folder. You run the [validate role](../../../docs/agents/process/roles/planning/validate.md), applying your own in-folder items. Edit nothing outside the selected folder.

Identify from your selection whether you are validating:

- **a planned or amended folder, a built folder whose module documentation a detached fix edited (`docs/agents/process/orchestration/detached.md`), or a documented folder whose module documentation does not conform to a source-unit row or milestone entry a planning-document edit altered, before its documentation commit, or a documented folder whose module documentation cross-references a folder whose module documentation a `test-failure` run edited** (do **not** read implementation source files); or
- **a built folder before its node or coupled revision commit** (also every file in the built folder and the check and test outputs provided by the orchestrator).

Then identify which kind of validation it is — full, follow-up (your selection hands you an earlier validate report), or cross-reference (your selection hands you a module-documentation edit) — and review the folder as `docs/agents/process/roles/planning/validate.md` ("Product") states for that kind.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`). The checks, and how a check passes and a finding exists, are `docs/agents/process/proof/review-checklist.md`. `"No EO&D detected"` is a valid conclusion.

For each finding against the selected folder whose edit you can state exactly, apply it to the folder as `"replace X with Y"` with `X` quoted verbatim — to its module documentation, and, on a built folder, to its files — keeping module documentation tautological, stateless, unnumbered, and within `docs/agents/process/turn/line-length.md`, and re-check only the lines you edited.

If you applied no edit, run no check. Otherwise, after your last edit, prove your edits in your worktree as `docs/agents/process/proof/linting-proof/once-after-edits.md` states for a validate run, running the `test` category filtered to the selected folder on a built folder or where an edit adds or changes an executable documentation example.

Route every other finding by `docs/agents/process/roles/planning/validate.md`, marking each finding and edit detached where `docs/agents/process/orchestration/detached.md` makes it so, and stating each handoff edit as `"replace X with Y"` with `X` quoted verbatim from the routed folder or document. Write nothing outside the selected folder.

End with the report of the role in `docs/agents/process/roles/planning/validate.md`, and sign.
