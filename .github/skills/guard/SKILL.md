---
name: guard
description: guard
disable-model-invocation: true
---
Write the TypeScript runtime guards (`[folder].guard.ts`) for the target node folder's interface (`[folder].interface.ts`), conforming to the folder's module documentation.

Provide one guard per owned type exported by `[folder].interface.ts`, deps included (`docs/agents/standards/code/guards.md`):

- **Data types** check presence, non-empty strings, ranges, enum membership, cross-field invariants, and every property's type (calling local guards for owned types and imported guards from owning folders for imported types — never inlining or re-authoring a foreign guard).
- **Owned classes** (including product, secret, single-use, entity, and error classes) check `value instanceof ClassName`, while their `ConstructorParams` object type receives the full data-shape guard (`docs/agents/standards/code/guards/classes.md`).
- **Deps / behavior interfaces** check method presence (`typeof value.invoke === "function"`).
- **Family product boundaries** validate encodings through the owning product package's receipt decoder (the form conformance check), never through hand-rolled raw-encoding shape checks (`docs/agents/standards/code/guards/guard-on-entry.md`).

If an imported type's guard is missing or lives in the wrong owner after running the `is SomeType` predicate search in `docs/agents/standards/code/guards.md`, report a discovery with your exact search patterns/paths and halt (`docs/agents/process/turn/discovery-halt.md`).

Close with the complete enumeration: every type `[folder].interface.ts` exports and the guard written for it (`docs/agents/process/turn/scope.md#coverage-canary`).

Conforms to: `docs/agents/standards/code/guards.md`, `docs/agents/standards/structure/tdd-ordering.md`.

Do only the TypeScript guard file. Follow `docs/agents/process/turn/loop.md`, `docs/agents/process/turn/scope.md`, and `docs/agents/process/turn/precedence.md`.


