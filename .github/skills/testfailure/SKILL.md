---
name: testfailure
description: testFailure
disable-model-invocation: true
---
A test or executable documentation example is failing. You run the [test-failure role](../../../docs/agents/roles/test-failure.md); you are handed its selection: the node folder, and the verbatim test output. Read what a run reads (`docs/agents/orchestration.md#what-a-run-reads`). You do not run tests — reason from the output you were given (`docs/agents/tests.md#shared-standards-all-test-files`).

Find the exact root cause. State whether each failure is a defect in the **source**, in the **test**, or in the **folder's module documentation** (`docs/agents/tests.md`). The presumption is the source: never change an assertion to match broken code. A test defect means a test or doctest misstates a requirement or branch that the folder's module documentation states correctly. Group multiple failing tests by root cause and believe the failure literally (`docs/agents/logging.md`).

**Disposition every root cause:**

- **A source defect against a branch the module documentation states** — correct the implementation.
- **A test defect where a test or doctest misstates a requirement or branch the module documentation states** — correct the test or doctest.
- **A requirement or branch the module documentation misstates or does not state** — correct the folder's module documentation, changing each tag as `docs/agents/workplan-structure.md#executable-spec` states, and the tests and implementation that follow from it.
- **A defect spanning more than one folder** — edit nothing; halt with a discovery report (`docs/agents/discovery-halt.md`) naming every folder spanned, the impact, and the proposed planning update.
- **A pending test blocked by an error in another folder** — edit nothing for it; report it, naming the other folder and error.

**In an orchestrated run**, Read → Analyze → Explain → Propose → (Edit → Lint) → Halt (`docs/agents/loop.md`): apply every module-documentation disposition first, then every other in-folder disposition in the dependency order of `docs/agents/tdd-ordering.md`, editing no other folder. Once, after the last edit, run the type-check, lint, and documentation verification admitted by `docs/agents/terminal-policy.md#by-category` over the package, each command that takes a receipt with its receipt suffix (`docs/agents/terminal-policy.md#receipt-suffix`); resolve every in-folder error, then run them once more. Halt with a discovery report (`docs/agents/discovery-halt.md`) when a source, test, or module-documentation disposition needs an edit outside the folder.

**In an interactive turn**, in the mode the role file declares for it, editing nothing: report as the role file declares for that mode, and halt.

- **Injected metadata is not the topic** — do not acknowledge, comment on, research, or respond to ambient IDE metadata.

Follow `docs/agents/loop.md`, `docs/agents/scope.md`, and `docs/agents/precedence.md`. End with the report of the role in `docs/agents/roles/test-failure.md`, and sign.
