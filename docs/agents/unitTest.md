# Unit Test and Executable Documentation Examples

Part of the [Tests](tests.md) topic; the [shared standards](tests.md#shared-standards-all-test-files) and [fixture rules](tests.md#fixtures-call-the-builder-directly) apply here.

Cited by: planning view (`generate`, `validate`) and implementation view (`implement`, `revise`, `unitTest` step). Governed by all Process topics.

## Two surfaces for folder obligations

Every folder's module documentation declares a non-empty `Requirements:` list (`REQ-ID` or `REQ-ID@vN`) and, where the folder holds a function, a branch contract (`BRANCH-ID` or `BRANCH-ID@vN`; see [workplan-structure](workplan-structure.md#executable-spec)). Together, unit tests and executable documentation examples match every current requirement tag and every current branch tag via structured `Covers:` lines:

- **Executable documentation examples** (`///` doctests in Rust; `@example` JSDoc doctests in TypeScript) carry the **public surface** of exported entry folders (including public type-only or interface-only folders).
- **In-folder unit test files** (`test.rs` / `test_*.rs` in Rust; `[folder].test.ts` / `[folder].*.test.ts` in TypeScript) carry **private obligations** — every internal branch, failure disposition, pre-effect single-use recovery path, and the obligations of package-visible folders.

## Authoring rules

- **Test precedes implementation.** Where a folder has a conformance check or an implementation, unit tests and executable doc examples are written **before** that conformance check or implementation, and the resulting missing-item build failure is the RED proof (see [tdd-ordering](tdd-ordering.md)). Type-only or interface-only folders have no separate RED build-failure step in Rust.
- **Collaborators and port substitutes.**
  - An external-service or OS-boundary adapter dependency (entropy, clock, file system, durable idempotency store, cipher, escalation, or remote service) is wired to its family package's stateful **port substitute** constructed in the state that triggers the target branch or refusal (see [mocks](mocks.md#port-substitutes)), asserting that the concrete's typed error carries the port's refusal unchanged.
  - A concrete's fixed inner call to an in-process family is wired to the declared inner concrete (or the port substitute where the inner family is an adapter).
  - Non-family TypeScript collaborator interfaces use their owning folder's interface builder (`buildIMyCollaborator`; see [mocks](mocks.md#classes--decompose-never-mock-the-class)).
- **Revisions and `@vN` tag updates.** When revising a built folder whose module documentation carries new or `@vN`-versioned requirement or branch tags, update implementation, unit tests, and executable doc examples in the same pass, update `Covers:` headers to match the current `@vN` tags, and **remove tests for retired branches**.
- Focus on transformations, receipt validation, branching, error dispositions, opaque-source fidelity, and single-use recovery. In TypeScript, do not duplicate type-surface checks ([interfaceTest](interfaceTest.md)) or per-property guard checklists ([guardTest](guardTest.md)).
- One behavior per test.

### The contract header here

Unit test blocks take the **full five-field header (`Covers`, `Contract`, `Arrange`, `Act`, `Assert`) and the inline `// Arrange` / `// Act` / `// Assert` markers** (see [tests](tests.md#every-test-states-its-contract)):

- **Covers** — the exact `REQ-ID` (including `@vN`) and `BRANCH-ID` (including `@vN`) from the folder's module documentation.
- **Contract** — the single branch from the folder's branch contract, condition → outcome.
- **Arrange** — the fixture (from builders/form generators) and port-substitute state establishing the variation the branch discriminates over.
- **Act** — the single call to the function under test.
- **Assert** — each output property or whole outer error, reference-downcast opaque member error, and extracted single-use input, stated independently of the arrangement.


