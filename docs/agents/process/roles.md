# Roles

The common rules of every role an orchestrated run takes, and the index of the role files, each holding one role's mode, its selection with precondition, its sources, its product, its report, and its routes.

Applies to every orchestrated run, both views, across Rust and TypeScript packages. This is a Process topic — it governs all other work.

## What the declaration owns

Each role's declaration — its mode, selection, sources, product, report, and routes — lives in its own file under `roles/`, listed below, and nowhere else. Each role prompt cites its role file and states only its procedure. A dispatched run reads its own role file, these common sections, and what [orchestration](orchestration/what-a-run-reads.md) names, and reports as [orchestration](orchestration/reports.md) states.

Every role acts on the statement of work where it lives: the planning documents, and the plan-only packages, plan-only folders, and module documentation inside the application. **No role selects or produces a separate markdown workplan file or node.**

Implementation and test files on disk are a source **only** for [implement](roles/implementation/implement.md), [revise](roles/implementation/revise.md), [lint-complaint](roles/implementation/lint-complaint.md), [test-failure](roles/implementation/test-failure.md), and [validate](roles/planning/validate.md) on a built folder. [`.agent/scope-guard/policy.json`](../../../.agent/scope-guard/policy.json) owns each role's path prefixes, and this declaration restates none of them.

A route to the owner queue holds a report for the owner; the [orchestrate](roles/orchestrators/orchestrate.md) or [orchestrate-planning](roles/orchestrators/orchestrate-planning.md) role continues every run that does not depend on it.

The planning documents are the documents of `docs/research` and `docs/planning`.

## Role files

- Dispatched by [orchestrate](roles/orchestrators.md): [refine](roles/planning.md), [frame](roles/planning.md), [plan](roles/planning.md), [generate](roles/planning.md), [validate](roles/planning.md), [fix](roles/planning.md), [implement](roles/implementation.md), [revise](roles/implementation.md), [lint-complaint](roles/implementation.md), [test-failure](roles/implementation.md), [correction](roles/planning.md), [planning-correction](roles/planning.md).
- Dispatched by [orchestrate-planning](roles/orchestrators.md): [research-frame](roles/document/research.md), [research-question](roles/document/research.md), [research-integrate](roles/document/research.md), [research-walk](roles/document/research.md), [research-rederive](roles/document/research.md), [research-conclude](roles/document/research.md), [author-document](roles/document.md), [validate-document](roles/document.md), [planning-correction](roles/planning.md).
- Run in the root session: [interview](roles/document.md).
