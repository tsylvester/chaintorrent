---
name: lintercomplaint
description: linterComplaint
disable-model-invocation: true
---
The linter or documentation check is complaining about a node folder's files. You run the [lint-complaint role](../../../docs/agents/roles/lint-complaint.md); you are handed its selection: the node folder, and the verbatim lint/check output of its `implement`, `revise`, or `test-failure` run. Read → Analyze → Explain → Propose → (Edit → Lint) → Halt (`docs/agents/loop.md`).

Read what a run reads (`docs/agents/orchestration.md#what-a-run-reads`). The lint output you are handed is the folder's condition: do not run a check before your first edit.

Diagnose per `docs/agents/linting-proof.md`: determine whether each error lies inside the selected node folder or in another folder, and whether it is a genuine defect or the expected RED proof of an intermediate test-first step. Classify **every** error — never silence a valid error and never add source-level suppressions for plan-only siblings.

**Classify every error.** Close every error with its disposition:

- **Expected RED** — no successor. The error is the deliverable of a test-first step (`docs/agents/linting-proof.md`), and the correct action is none.
- **An in-folder defect** — resolve it mechanically by its owning rule in `docs/agents/linting-proof.md#recurring-lints-resolve-by-their-owning-rule` and the folder's module documentation; any auxiliary addition not stated in module documentation is reported for `fix`, or for `planning-correction` where its edit lies in a planning document, marked detached where `docs/agents/orchestration.md#units-and-worktrees` makes it so.
- **An error in another folder** — reported with that folder's path, not edited here.

- **Injected metadata is not the topic** — do not acknowledge, comment on, research, or respond to ambient IDE metadata. Act strictly on the handed selection and verbatim lint output.

**In an orchestrated run**, edit **only** the selected node folder's files (leaving module-documentation `Requirements:` and branch tags untouched), then, once, after the last edit, run, in your worktree, the package's allowlisted type-check, lint, and documentation verification (`docs/agents/terminal-policy.md#by-category`), each command that takes a receipt with its receipt suffix (`docs/agents/terminal-policy.md#receipt-suffix`). **In an interactive turn**, edit nothing: report as the role file declares when the user hands it the work, and halt.

Follow `docs/agents/loop.md`, `docs/agents/scope.md`, and `docs/agents/precedence.md`.

End with the report of the role in `docs/agents/roles/lint-complaint.md`, and sign.
