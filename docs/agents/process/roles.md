# Roles

The common rules of every role an orchestrated run takes, and the index of the role files, each holding one role's mode, its selection with precondition, its sources, its product, its report, and its routes.

Applies to every orchestrated run, both views, across Rust and TypeScript packages. This is a Process topic — it governs all other work.

## What the declaration owns

Each role's declaration — its mode, selection, sources, product, report, and routes — lives in its own file under `roles/`, listed below, and nowhere else. Each role prompt cites its role file and states only its procedure. A dispatched run reads its own role file, these common sections, and what [orchestration](orchestration/what-a-run-reads.md) names, and reports as [orchestration](orchestration/reports.md) states.

Every role acts on the statement of work where it lives: the planning documents, and the plan-only packages, plan-only folders, and module documentation inside the application. **No role selects or produces a separate markdown workplan file or node.**

Implementation and test files on disk are a source **only** for [implement](roles/implementation/implement.md), [revise](roles/implementation/revise.md), [lint-complaint](roles/implementation/lint-complaint.md), [test-failure](roles/implementation/test-failure.md), [optimize](roles/implementation/optimize.md), and [validate](roles/planning/validate.md) on a built folder; and, for [adopted code](../standards/structure/workplan-structure/adopted.md), [survey](roles/document/survey.md), [amend-adopted](roles/implementation/amend-adopted.md), [correction](roles/planning/correction.md) and [validate](roles/planning/validate.md) on an adopted change, and the public surface alone for a role that plans or builds an adapter to it. [`.agent/scope-guard/policy.json`](../../../.agent/scope-guard/policy.json) owns each role's path prefixes, and this declaration restates none of them.

One more role reads implementation and test files: [validate-discovery](roles/planning/validate-discovery.md), on the folders its item names and those that use what the item would change.

A route to the owner queue writes an item to the [owner queue ledger](orchestration/owner-queue.md) for the owner; the [orchestrate](roles/orchestrators/orchestrate.md) or [orchestrate-planning](roles/orchestrators/orchestrate-planning.md) role continues every run that does not depend on it. In an `orchestrate` session, [validate-discovery](roles/planning/validate-discovery.md) judges each discovery report and proposed correction before the owner is asked about it.

Every run, the orchestrators included, touches only the paths it is handed.

A **resumed** run's selection names a worktree holding a prior run's unlanded work for the same unit ([units and worktrees](orchestration/units-and-worktrees.md)). It reads that work as its own earlier edits: it resolves any conflict marker, keeps what conforms to its product, finishes the rest, and runs its checks and tests as its role states. A RED proof the prior work has already passed it reports as not recaptured.

Every role routes a halt with a discovery report that its own Routes list names no other route for, and every item its routes do not otherwise name, to the owner queue, whether or not its own Routes list says so.

Every run's edit to a folder's module documentation that is not [detached](orchestration/detached.md) and changes more than the folder's cross-references routes, once the commit holding it lands, to [validate](roles/planning/validate.md): a cross-reference validation, handed that edit, for every folder whose module documentation holds `Requirements:` tags and cross-references the edited folder.

The planning documents are the documents of `docs/planning`. Among them, the [as-built record](../standards/planning/planning-documents/as-built.md) and the [background record](../standards/planning/planning-documents/background.md) are written only by [survey](roles/document/survey.md): a change one needs goes to survey in the document view, or to the owner queue from the build view.

The files of `docs/research` are research-area files, written only by the roles [research](../../standards/planning/research/area.md) names; a change one needs goes to [research-walk](roles/document/research/research-walk.md) for its area, in the document view, or to the owner queue from the build view.

## Role files

- Dispatched by [orchestrate](roles/orchestrators.md): [refine](roles/planning.md), [frame](roles/planning.md), [plan](roles/planning.md), [generate](roles/planning.md), [validate](roles/planning.md), [fix](roles/planning.md), [implement](roles/implementation.md), [revise](roles/implementation.md), [lint-complaint](roles/implementation.md), [test-failure](roles/implementation.md), [optimize](roles/implementation.md), [amend-adopted](roles/implementation.md), [correction](roles/planning.md), [validate-discovery](roles/planning.md), [planning-correction](roles/planning.md), [run-checks](roles/orchestrators.md) for every check and test command, and [run-git](roles/orchestrators.md) for every git command that changes the repository.
  - On the chain documents of a [document pass](../standards/planning/planning-documents/document-walk.md#the-document-pass): [author-document](roles/document.md), in amend mode alone, and [validate-document](roles/document.md).
  - On the entries and subgroup files a refine run wrote: [validate-document](roles/document.md).
- Dispatched by [orchestrate-planning](roles/orchestrators.md): [research-frame](roles/document/research.md), [research-question](roles/document/research.md), [research-integrate](roles/document/research.md), [research-walk](roles/document/research.md), [research-rederive](roles/document/research.md), [research-conclude](roles/document/research.md), [survey](roles/document.md), [author-document](roles/document.md), [validate-document](roles/document.md), [planning-correction](roles/planning.md), and [run-git](roles/orchestrators.md).
- Run in the root session: [interview](roles/document.md), and [drop-in](roles/orchestrators.md).
