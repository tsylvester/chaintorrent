# Intra-folder dependency order and RED proof

Part of [TDD & Dependency Ordering](../tdd-ordering.md).

Within a node folder, files are written in dependency order:

1. **Interface** (preceded in TypeScript by the **interface test**)
2. **Builders** (builders, invalidators, function mocks, form generators, or port substitutes)
3. **Tests** (unit tests, executable documentation examples, TypeScript guard tests, and contract tests)
4. **Conformance checks and implementation** (product receipt decoders, TypeScript runtime guards, and the implementation)

The folder's own module root (`mod.rs` in Rust; `[folder].ts` in TypeScript) wires each file into the build as that step runs; rewriting a plan-only folder's empty module root across those steps before its node commit is explicitly admitted (see [workplan-structure](../workplan-structure/plan-only.md)).

- **Rust folder realization:** `interface.rs` → `mock.rs` (behind `test-support`) → `test.rs` / `test_*.rs` and `///` executable documentation examples (RED = build failure caused by the missing conformance check or implementation) → conformance check (receipt decoder) and implementation (`mod.rs`).
- **TypeScript folder realization:** `[folder].interface.test.ts` (RED = missing interface exports) → `[folder].interface.ts` → `[folder].mock.ts` → `[folder].guard.test.ts`, `[folder].test.ts`, and `@example` JSDoc doctests (RED = missing guard/conformance check or implementation) → `[folder].guard.ts` (runtime guard / conformance check) and `[folder].ts` (implementation).
- **Type-only and interface-only folders:** Where a folder holds only types or an interface and has neither a conformance check nor an implementation, it has no separate RED build-failure step in Rust (while in TypeScript `[folder].interface.test.ts` still precedes `[folder].interface.ts`), and it proves its `Requirements:` tags through executable documentation examples where public and tagged in-folder unit tests where package-visible.

## The order is immutable

Never invert the dependency graph: a test always precedes the conformance check, guard, or implementation it proves, and builders always precede the tests that consume them.

**Order canary.** Any step or implementation sequence in which a conformance check, guard, or implementation precedes its test, or in which a test and its implementation are written together without the intermediate RED build-failure proof (where applicable), is invalid and discarded (see [traceability](../../../process/turn/traceability.md)).
