---
name: testfailure
description: testFailure
disable-model-invocation: true
---
A test or executable documentation example is failing. You run the [test-failure role](../../../docs/agents/process/roles/implementation/test-failure.md); you are handed its selection: the node folder, and the verbatim test output. Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`). You do not run tests — reason from the output you were given (`docs/agents/standards/testing/tests/shared-standards.md`).

Find the exact root cause. State whether each failure is a defect in the **source**, in the **test**, or in the **folder's module documentation** (`docs/agents/standards/testing/tests.md`). The presumption is the source: never change an assertion to match broken code. A test defect means a test or doctest misstates a requirement or branch that the folder's module documentation states correctly. Group multiple failing tests by root cause and believe the failure literally (`docs/agents/process/proof/debugging.md`).

**Disposition every root cause:**

- **A source defect against a branch the module documentation states** — correct the implementation.
- **A test defect where a test or doctest misstates a requirement or branch the module documentation states** — correct the test or doctest.
- **A requirement or branch the module documentation misstates or does not state** — correct the folder's module documentation, changing each tag as `docs/agents/standards/structure/workplan-structure/executable-spec.md` states, and the tests and implementation that follow from it.
- **A defect spanning more than one folder** — edit nothing; halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) naming every folder spanned, the impact, and the proposed planning update, for `correction` where the folders are built.
- **A pending test blocked by an error in another folder** — edit nothing for it; report it, naming the other folder and error.

**In an orchestrated run**, Read → Analyze → Explain → Propose → (Edit → Lint) → Halt (`docs/agents/process/turn/loop.md`): apply every module-documentation disposition first, then every other in-folder disposition in the dependency order of `docs/agents/standards/structure/tdd-ordering.md`, editing no other folder. Once, after the last edit, run the `format`, `typecheck`, `lint`, and `doc` categories the package's language binds (`docs/agents/process/terminal-policy/by-category.md`) over the package, each command that takes a receipt with its receipt suffix (`docs/agents/process/terminal-policy/receipts.md`); resolve every in-folder error, then run them once more. Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) when a source, test, or module-documentation disposition needs an edit outside the folder.

**In an interactive turn**, in the mode the role file declares for it, editing nothing: report as the role file declares for that mode, and halt.

- **Injected metadata is not the topic** — do not acknowledge, comment on, research, or respond to ambient IDE metadata.

Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`. End with the report of the role in `docs/agents/process/roles/implementation/test-failure.md`, and sign.
