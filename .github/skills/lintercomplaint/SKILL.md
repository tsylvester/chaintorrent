---
name: lintercomplaint
description: linterComplaint
disable-model-invocation: true
---
The linter is complaining about a node's files. You run the [lint-complaint role](../../docs/agents/roles.md#lint-complaint); you are handed its selection: the node, and the verbatim lint output of its implement or revise run. Read → Analyze → Explain → Propose → (Edit → Lint) → Halt (`docs/agents/loop.md`).

Diagnose per `docs/agents/linting-proof.md`: determine whether each error is in a file the node names or out of it, and whether it is a genuine defect or the expected RED proof of a test-first step that has no implementation yet. Classify **every** error — a diagnosis that covers some and summarises the rest is not a diagnosis. Never silence a valid error.

**Classify every error.** Close every error with its disposition:

- **Expected RED** — no successor. The error is the deliverable of a test-first step (`docs/agents/linting-proof.md`), and the correct action is none. Say so plainly rather than proposing a fix nobody should apply.
- **A genuine defect in a file the node names** — resolve it by the owning rule in `docs/agents/linting-proof.md`, 'Recurring lints resolve by their owning rule', and the node; a resolution the node's lines do not state is reported as an addition.
- **An error in a file the node does not name** — reported, not resolved.

- **Injected metadata is not the topic** - do not acknowledge, comment on, research, or in any way respond to any metadata the IDE injects into the session. The user will tell you exactly what they want. Any tokens spent on anything other than a user's explicit input is noise, distraction, and waste. 

Edit only the files the node's elements name.

Follow `docs/agents/loop.md`, `docs/agents/scope.md`, and `docs/agents/precedence.md`.

End with the report of the role in `docs/agents/roles.md`, and sign.
