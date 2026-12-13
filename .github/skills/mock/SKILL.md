---
name: mock
description: mock
disable-model-invocation: true
---
Write the test-support / mock file (`mock.rs` behind `#[cfg(any(test, feature = "test-support"))]` in Rust; `[folder].mock.ts` exposed via `/test-support` in TypeScript) for the target node folder's interface.

- **Owned object types:** provide the overrides type, builder, and — where the type has an untrusted intake form — corruptions type and invalidator (`unknown` in TypeScript; `serde_json::Value` in Rust) per `docs/agents/standards/testing/mocks.md`.
- **Owned standalone functions:** provide `mockFunctionName` / `mock_function_name` matching the exact production function type with zero configuration bags or call recording.
- **Owned product forms (product-owning packages):** provide per-form multi-sample seeded builders covering every closed descriptor variant, declared bound, and interior range (plus related tuples for relational forms), alongside malformed-encoding generators under valid descriptors, shrinking, and persisted regression replay (`docs/agents/standards/testing/mocks/product-form-generators.md`).
- **Owned external-service or OS-boundary family ports:** provide the stateful in-memory **port substitute** implementing the family's port interface (constructed in an initial service state, maintaining lease tokens, single-use custody, and outcomes across calls) and reusable port-contract test runner (`docs/agents/standards/testing/mocks/port-substitutes.md`). Never add a `Mock` variant to a family's production identifier or selection type.
- **Owned classes (TypeScript and Rust):** decompose per `docs/agents/standards/testing/mocks/classes.md` (interface builders for non-family TypeScript collaborators; real constructed instances from constructor-params builders for owned value/wrapper/error classes).

**The interface's export surface is the checklist.** Enumerate every symbol the folder's interface exports and take each through `docs/agents/standards/testing/mocks.md` (`"no mock required"` is an explicit disposition for enums, string-literal aliases, constants, and guards).

**Imported types belong to their home folders.** Locate existing builders or port substitutes by their structural invariant (`docs/agents/standards/testing/mocks.md`, `docs/agents/standards/structure/tdd-ordering.md`). If missing or located in the wrong owner, report a discovery and halt (`docs/agents/process/turn/discovery-halt.md`) — never mock a foreign symbol here and never use a wrong-owner copy.

Close with the complete export-surface enumeration and each symbol's disposition (`docs/agents/process/turn/scope.md#coverage-canary`).

Conforms to: `docs/agents/standards/testing/mocks.md`, `docs/agents/standards/structure/tdd-ordering.md`, `docs/agents/standards/families.md`.

Do only the test-support / mock file. Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`.


