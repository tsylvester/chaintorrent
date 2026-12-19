---
name: lintercomplaint
description: linterComplaint
disable-model-invocation: true
---
The linter or documentation check is complaining about a node folder's files. You run the [lint-complaint role](../../../docs/agents/process/roles/implementation/lint-complaint.md); you are handed its selection: the node folder, and the verbatim lint/check output of its `implement`, `revise`, `test-failure`, or `validate` run. Read → Analyze → Explain → Propose → (Edit → Lint) → Halt (`docs/agents/process/turn/loop.md`).

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`). The lint output you are handed is the folder's condition: do not run a check before your first edit.

Diagnose per `docs/agents/process/proof/linting-proof.md`: determine whether each error lies inside the selected node folder or in another folder, and whether it is a genuine defect or the expected RED proof of an intermediate test-first step. Classify **every** error — never silence a valid error and never add source-level suppressions for plan-only siblings.

**Classify every error.** Close every error with its disposition:

- **Expected RED** — no successor. The error is the deliverable of a test-first step (`docs/agents/process/proof/linting-proof.md`), and the correct action is none.
- **An in-folder defect** — resolve it mechanically by its owning rule in `docs/agents/process/proof/linting-proof/recurring-lints.md` and the folder's module documentation; any auxiliary addition not stated in module documentation is reported for `fix`, or for `planning-correction` where its edit lies in a planning document, marked detached where `docs/agents/process/orchestration/detached.md` makes it so.
- **An error in another folder** — reported with that folder's path, not edited here.

- **Injected metadata is not the topic** — do not acknowledge, comment on, research, or respond to ambient IDE metadata. Act strictly on the handed selection and verbatim lint output.

**In an orchestrated run**, edit **only** the selected node folder's files (leaving module-documentation `Requirements:` and branch tags untouched), then, once, after the last edit, run, in your worktree, the `format`, `typecheck`, `lint`, and `doc` categories the package's language binds (`docs/agents/process/terminal-policy/by-category.md`), each command that takes a receipt with its receipt suffix (`docs/agents/process/terminal-policy/receipts.md`). **In an interactive turn**, edit nothing: report as the role file declares when the user hands it the work, and halt.

Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`.

End with the report of the role in `docs/agents/process/roles/implementation/lint-complaint.md`, and sign.
