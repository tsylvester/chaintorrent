# Finding the imported guard — search the predicate, never a name

Part of [Guards](../guards.md).

You do not guess guard names. A wrong guess followed by "no guard exists" is a failed task. Guard names are guesses; type predicates are facts. Any guard for type `SomeType`, whatever it is named, contains `is SomeType` in its signature — that is what makes it a guard for that type. Search on the **type** name, never the **property** name.

Run these in order; stop at the first hit:

1. Resolve the property's real type and its home interface/import.
2. Search the owning folder for `is SomeType`.
3. Search the whole repo for `is SomeType` (shared guards live in shared packages).
4. Search for existing callers — another guard already importing it. Copy its import.

Only if every search returns nothing may you report no guard exists, and the halt report must include the exact patterns you searched and where. A halt report without search evidence is a guess.

The owning-folder search is a fast path, not a boundary. The owning folder is where the guard *should* be, so it is worth trying first — but a miss there proves nothing, and the whole-repo search is not optional after it. The general rule is owned by [tdd-ordering](../../structure/tdd-ordering/locate-before-create.md): search the structural invariant, never the name or the placement, because those describe where the codebase is going and not the code you are searching.

## What the search finds is not always a whole guard

A search that finds something ends in one of the states below; a search that finds nothing ends in [Missing guard → halt](missing-guard.md) (see [tdd-ordering](../../structure/tdd-ordering/locate-before-create.md)).

**A compliant guard in its owning module that checks what you need.** Import it from its owning folder path and call it. Do not write a second guard for a type that already has one.

**A guard in the wrong owner, under a non-compliant name, or that does not check what you need** — placed outside its owning interface's folder, vacuous where the type has structure, or silent on an invariant you require. Report a discovery naming the owning folder and the required correction (see [discovery-halt](../../../process/turn/discovery-halt.md)) and halt. Do not compensate by inlining the missing check at your call site: that is the *inlining foreign structure* substitute below, and it drifts from the owner's definition the moment the type changes.

**More than one guard for the same type.** Report both and halt so the duplicate can be resolved in its owning folder. Calling the wrong one silently entrenches it.
