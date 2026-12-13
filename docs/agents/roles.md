# Roles

The common rules of every role an orchestrated run takes, and the index of the role files, each holding one role's mode, its selection with precondition, its sources, its product, its report, and its routes.

Applies to every orchestrated run, both views, across Rust and TypeScript packages. This is a Process topic — it governs all other work.

## What the declaration owns

Each role's declaration — its mode, selection, sources, product, report, and routes — lives in its own file under `roles/`, listed below, and nowhere else. Each role prompt cites its role file and states only its procedure. A dispatched run reads its own role file, these common sections, and what [orchestration](orchestration.md#what-a-run-reads) names, and reports as [orchestration](orchestration.md#reports-are-the-output) states.

Every role acts on the statement of work where it lives: the planning documents, and the plan-only packages, plan-only folders, and module documentation inside the application. **No role selects or produces a separate markdown workplan file or node.**

Implementation and test files on disk are a source **only** for [implement](roles/implement.md), [revise](roles/revise.md), [lint-complaint](roles/lint-complaint.md), [test-failure](roles/test-failure.md), and [validate](roles/validate.md) on a built folder. [`.agent/scope-guard/policy.json`](../../.agent/scope-guard/policy.json) owns each role's path prefixes, and this declaration restates none of them.

A route to the owner queue holds a report for the owner; the [orchestrate](roles/orchestrate.md) or [orchestrate-planning](roles/orchestrate-planning.md) role continues every run that does not depend on it.

The planning documents are the documents of `docs/research` and `docs/planning`.

## Role files

- Dispatched by [orchestrate](roles/orchestrate.md): [refine](roles/refine.md), [frame](roles/frame.md), [plan](roles/plan.md), [generate](roles/generate.md), [validate](roles/validate.md), [fix](roles/fix.md), [implement](roles/implement.md), [revise](roles/revise.md), [lint-complaint](roles/lint-complaint.md), [test-failure](roles/test-failure.md), [correction](roles/correction.md), [planning-correction](roles/planning-correction.md).
- Dispatched by [orchestrate-planning](roles/orchestrate-planning.md): [research-frame](roles/research-frame.md), [research-question](roles/research-question.md), [research-integrate](roles/research-integrate.md), [research-walk](roles/research-walk.md), [research-rederive](roles/research-rederive.md), [research-conclude](roles/research-conclude.md), [author-document](roles/author-document.md), [validate-document](roles/validate-document.md), [planning-correction](roles/planning-correction.md).
- Run in the root session: [interview](roles/interview.md).
