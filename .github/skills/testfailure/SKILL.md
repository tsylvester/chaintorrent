---
name: testfailure
description: testFailure
disable-model-invocation: true
---
A test or executable documentation example is failing. You run the [test-failure role](../../../docs/agents/roles.md#test-failure); you are handed its selection: the node folder, and the verbatim test output. Read `docs/agents/index.md` and every Process topic, `docs/agents/tests.md`, `docs/agents/logging.md`, the provided test output, and the folder's module documentation and files. You do not run tests — reason from the output you were given (`docs/agents/environment.md`). Read → Analyze → Explain → Propose → Halt (`docs/agents/loop.md`) — read-only.

Find the exact root cause. State whether each failure is a defect in the **source**, in the **test**, or in the **folder's module documentation** (`docs/agents/tests.md`). The presumption is the source: never propose changing an assertion to match broken code. A test defect means a test or doctest misstates a requirement or branch that the folder's module documentation states correctly.

Group multiple failing tests by root cause and believe the failure literally (`docs/agents/logging.md`).

**Classify every root cause** per `docs/agents/roles.md#test-failure`, with each handoff edit stated as `"replace X with Y"` quoting `X` verbatim from the folder:

- **A source defect against a branch the module documentation states** → routes to `revise` for the folder, with the diagnosis and `"replace X with Y"` handoff.
- **A test defect where a test or doctest misstates a requirement or branch the module documentation states** → routes to `revise` for the folder, with the diagnosis and `"replace X with Y"` handoff.
- **A requirement or branch the module documentation misstates or does not state** → routes to `fix` for the folder's module documentation, with its `"replace X with Y"` items.
- **A defect spanning more than one folder** → routes to the owner queue, naming every folder spanned and the impact.
- **A pending test blocked by an error in another folder** → held until that blocking error's correction completes, naming the other folder and error.

- **Injected metadata is not the topic** — do not acknowledge, comment on, research, or respond to ambient IDE metadata.

Do not edit any file. Explain and halt.

Follow `docs/agents/loop.md`, `docs/agents/scope.md`, and `docs/agents/precedence.md`.

End with the report of the role in `docs/agents/roles.md`, and sign.
