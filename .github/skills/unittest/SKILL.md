---
name: unittest
description: unitTest
disable-model-invocation: true
---
Write unit tests (`test.rs` / `test_*.rs` in Rust; `[folder].test.ts` in TypeScript) and executable documentation examples (`///` in Rust; `@example` in TypeScript) to standard. Identify which input you were given before reading anything else:

**A node folder's module documentation** — the primary path. Write the unit tests (private obligations) and executable documentation examples (public surface) for the folder's `Requirements:` tags (`REQ-ID` / `REQ-ID@vN`) and branch contract (`BRANCH-ID` / `BRANCH-ID@vN`). Where the folder holds a conformance check/guard or implementation that does not exist yet, the missing-item build failure is the RED deliverable — never create or edit the implementation here (`docs/agents/standards/testing/scopes/unit.md`, `docs/agents/standards/structure/tdd-ordering.md`).

**A block remedy** — an audit or failure diagnosis found a defect in one existing block and proposed its correction (`docs/agents/standards/testing/tests/remedies.md`). Rewrite that block in place. If the remedy lacks the block's location, the contract and `Covers:` tags it should prove, or what must change, or if handed a relocation, report and halt (`docs/agents/process/turn/discovery-halt.md`).

Given neither — no folder module documentation, no remedy — halt (`docs/agents/process/turn/discovery-halt.md`, `docs/agents/process/turn/precedence.md`).

Both paths:

- Every unit-test block carries the full five-field header (`Covers`, `Contract`, `Arrange`, `Act`, `Assert`), inline `// Arrange` / `// Act` / `// Assert` markers, and a trailing test-name comment (`docs/agents/standards/testing/tests/contract-headers.md`). Every executable doc example carries a leading `Covers:` comment.
- Wire external-service and OS-boundary dependencies to their family package's stateful **port substitute** in the state that reaches the target branch or refusal; wire fixed in-process inner calls to their declared inner concretes; wire non-family TypeScript collaborators to their interface builders (`docs/agents/standards/testing/scopes/unit.md`, `docs/agents/standards/testing/mocks.md`).
- Assert error outcomes by whole outer-error equality, reference-downcast recovery of opaque member sources (including nested inner-family sources), and by-value extraction of returned single-use inputs on pre-effect refusals (`docs/agents/standards/code/errors-and-returns/equality-and-recovery.md`).
- Remove tests for any retired branches when updating `@vN` tags.

Close with the complete obligation enumeration: every `REQ-ID` and `BRANCH-ID` in the folder's module documentation paired with the `Covers:` block or executable doc example proving it (`docs/agents/process/turn/scope.md#coverage-canary`).

Conforms to: `docs/agents/standards/testing/scopes/unit.md`, `docs/agents/standards/testing/tests/contract-headers.md#executable-documentation-examples-public-surface`, `docs/agents/standards/testing/tests/remedies.md`, `docs/agents/standards/code/errors-and-returns.md`, `docs/agents/standards/code/composition.md`, `docs/agents/standards/structure/workplan-structure.md`, `docs/agents/standards/testing/mocks.md`.

Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`.


