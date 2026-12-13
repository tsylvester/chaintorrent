# TDD & Dependency Ordering

Work proceeds test-first, in bottom-up dependency order across packages, node folders, and files inside each node folder. This topic owns the TDD cycle, intra-folder and inter-folder dependency order, and the locate-before-create search procedure across Rust and TypeScript; [workplan-structure](workplan-structure.md) owns package, node-folder, and module-documentation anatomy.

Cited by: planning view (`refine`, `frame`, `plan`, `generate`) and implementation view (`implement`, `revise`, `test-failure`, and every element prompt). Governed by all Process topics.

## Intra-folder dependency order and RED proof

Within a node folder, files are written in dependency order:

1. **Interface** (preceded in TypeScript by the **interface test**)
2. **Builders** (builders, invalidators, function mocks, form generators, or port substitutes)
3. **Tests** (unit tests, executable documentation examples, TypeScript guard tests, and contract tests)
4. **Conformance checks and implementation** (product receipt decoders, TypeScript runtime guards, and the implementation)

The folder's own module root (`mod.rs` in Rust; `[folder].ts` in TypeScript) wires each file into the build as that step runs; rewriting a plan-only folder's empty module root across those steps before its node commit is explicitly admitted (see [workplan-structure](workplan-structure.md#plan-only-folder)).

- **Rust folder realization:** `interface.rs` → `mock.rs` (behind `test-support`) → `test.rs` / `test_*.rs` and `///` executable documentation examples (RED = build failure caused by the missing conformance check or implementation) → conformance check (receipt decoder) and implementation (`mod.rs`).
- **TypeScript folder realization:** `[folder].interface.test.ts` (RED = missing interface exports) → `[folder].interface.ts` → `[folder].mock.ts` → `[folder].guard.test.ts`, `[folder].test.ts`, and `@example` JSDoc doctests (RED = missing guard/conformance check or implementation) → `[folder].guard.ts` (runtime guard / conformance check) and `[folder].ts` (implementation).
- **Type-only and interface-only folders:** Where a folder holds only types or an interface and has neither a conformance check nor an implementation, it has no separate RED build-failure step in Rust (while in TypeScript `[folder].interface.test.ts` still precedes `[folder].interface.ts`), and it proves its `Requirements:` tags through executable documentation examples where public and tagged in-folder unit tests where package-visible.

### The order is immutable

Never invert the dependency graph: a test always precedes the conformance check, guard, or implementation it proves, and builders always precede the tests that consume them.

**Order canary.** Any step or implementation sequence in which a conformance check, guard, or implementation precedes its test, or in which a test and its implementation are written together without the intermediate RED build-failure proof (where applicable), is invalid and discarded (see [traceability](traceability.md)).

## Bottom-up across packages and node folders

- **Permanent package placement.** Shared-product, family, and algebraic-capability packages are built in their permanent locations ahead of their first dependent and never nested inside a caller.
- **Leaf-to-entry folder order.** Within a family package, node folders build from leaf product and declaration types up through the port interface and acceptance function to the family call (and port substitute).
- **Acyclic readiness.** Because plan-only packages and plan-only folders build empty and the workspace graph is strictly acyclic, a node folder is ready to build and check as soon as its module documentation is committed and the folders it depends on are done. Building a folder touches no other folder, and the node commit holds that finished folder alone.

## Locate before create

Always locate an existing resource — type, product form, guard, builder, port substitute, helper, or function — before assuming it does not exist, proposing a new folder for it, or writing its logic inline. Logic about to be written inline is a resource too: before writing a transform, encoding, comparison, or check, search for a function that already performs it. A function that exists is called, never re-implemented.

<a id="search-the-invariant-never-the-convention"></a>
### Search the invariant, never the convention

Never search solely by guessed symbol names or assumed folder paths. Search on the **structural invariant** that defines the resource:

- TypeScript type guard → type predicate `is SomeType` (see [guards](guards.md));
- Builder → `SomeType` in the return position (see [mocks](mocks.md));
- Function mock → `: SomeFn` type annotation;
- Port substitute → `impl IMyServicePort` (Rust) or `: IMyServicePort` (TypeScript) inside the family package's test-support module;
- Function or utility → its input type in parameter position and its output type in return position, and the call sites that pass those types.

When the invariant search returns nothing, inspect existing call sites to trace imports to their true definition.

<a id="outcomes-of-the-search"></a>
### Outcomes of the search

- **Found in its rightful owner and compliant.** Import it through its folder module path and use it. Writing a duplicate copy is prohibited.
- **Found in the wrong owner, under a non-compliant name, or missing required capabilities.** Do **not** use a wrong-owner symbol and do **not** record deferred debt in a separate To-Do list. Touching another built folder is outside your scope: report a discovery naming that built folder and the required correction (see [discovery-halt](discovery-halt.md), [correction](roles/correction.md)) and halt.
- **Not found.** For logic only this folder needs, write it in this folder. For anything else, report a discovery carrying the **exact patterns and paths searched** and halt (see [discovery-halt](discovery-halt.md)).
- **Not found, and needed by more than one folder.** It belongs to no caller. Report the patterns and paths searched, propose the planning update that gives it its own node folder, and halt.
- **More than one candidate.** Report both locations as a duplication discovery and halt so the non-owning duplicate can be retired cleanly.

## Precedence

This topic outranks the statement of work. Any step that writes a conformance check, guard, or implementation before its test, builds a consumer ahead of its producer package or folder, touches another folder during a node-folder build, uses a wrong-owner symbol instead of halting with a discovery, or introduces a cycle between unbuilt folders is defective — comply with this topic and report the discrepancy.


