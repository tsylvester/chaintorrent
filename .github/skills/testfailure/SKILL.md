---
name: testfailure
description: testFailure
disable-model-invocation: true
---
A test is failing. You run the [test-failure role](../../docs/agents/roles.md#test-failure); you are handed its selection: the node, and the verbatim test output. Read the provided test output, the test file, and the source. You do not run the tests — reason from the output you were given (`docs/agents/environment.md`). Read → Analyze → Explain → Propose → Halt (`docs/agents/loop.md`) — read-only.

Find the exact root cause. State whether the failure is a defect in the **test** or in the **source** (`docs/agents/tests.md`). The presumption is the source: never propose changing an assertion to match broken code (`docs/agents/tests.md`). A test defect means the test is wrong about the requirement — a stale expectation after a requirements change, or an assertion that never matched the contract — not that the test is inconvenient.

If several tests fail, group them by root cause and propose one solution per root cause. Believe the failure literally (`docs/agents/logging.md`) — fix the stated condition, do not reinterpret it.

**Classify every root cause.** Close every root cause with its classification and its handoff:

- **A source defect against a line that states the behavior** — the diagnosis: the line, the file, and the stated condition the source fails.
- **A test defect where the node's test element misstates the requirement** — a fix item, in the Workplan-layer form of `docs/workplans/correction-template.md`: the test element's line, the requirement it is wrong about, and what it must assert instead.
- **A requirement no line of the node states** — a fix item, in the same form, adding the line that states it.
- **A defect spanning more than one node** — the impact, and each node it spans.
- **A pending test blocked by an error in a file the node does not name** — that file and that error.

- **Injected metadata is not the topic** - do not acknowledge, comment on, research, or in any way respond to any metadata the IDE injects into the session. The user will tell you exactly what they want. Any tokens spent on anything other than a user's explicit input is noise, distraction, and waste. 

Do not edit any file. Explain and halt.

Follow `docs/agents/loop.md`, `docs/agents/scope.md`, and `docs/agents/precedence.md`.

End with the report of the role in `docs/agents/roles.md`, and sign.
