# Locate before create

Part of [TDD & Dependency Ordering](../tdd-ordering.md).

Always locate an existing resource — type, product form, guard, builder, port substitute, helper, or function — before assuming it does not exist, proposing a new folder for it, or writing its logic inline. Logic about to be written inline is a resource too: before writing a transform, encoding, comparison, or check, search for a function that already performs it. A function that exists is called, never re-implemented.

## Search the invariant, never the convention

Never search solely by guessed symbol names or assumed folder paths. Search on the **structural invariant** that defines the resource:

- TypeScript type guard → type predicate `is SomeType` (see [guards](../../code/guards.md));
- Builder → `SomeType` in the return position (see [mocks](../../testing/mocks.md));
- Function mock → `: SomeFn` type annotation;
- Port substitute → `impl IMyServicePort` (Rust) or `: IMyServicePort` (TypeScript) inside the family package's test-support module;
- Function or utility → its input type in parameter position and its output type in return position, and the call sites that pass those types.

When the invariant search returns nothing, inspect existing call sites to trace imports to their true definition.

## Outcomes of the search

- **Found in its rightful owner and compliant.** Import it through its folder module path and use it. Writing a duplicate copy is prohibited.
- **Found in the wrong owner, under a non-compliant name, or missing required capabilities.** Do **not** use a wrong-owner symbol and do **not** record deferred debt in a separate To-Do list. Touching another built folder is outside your scope: report a discovery naming that built folder and the required correction (see [discovery-halt](../../../process/turn/discovery-halt.md), [correction](../../../process/roles/planning/correction.md)) and halt.
- **Found in [adopted code](../workplan-structure/adopted.md).** Its owner and name are neither wrong nor non-compliant. Use it through the adapter the folder's module documentation names. Where none is planned, report a discovery proposing one, and halt.
- **Not found.** For logic only this folder needs, write it in this folder. For anything else, report a discovery carrying the **exact patterns and paths searched** and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)).
- **Not found, and needed by more than one folder.** It belongs to no caller. Report the patterns and paths searched, propose the planning update that gives it its own node folder, and halt.
- **More than one candidate.** Report both locations as a duplication discovery and halt so the non-owning duplicate can be retired cleanly.
