# Forbidden substitutes

Part of [Guards](../guards.md).

If the code matches any of these, the guard is wrong — even if it compiles, even if tests pass:

```ts
function isSomeType(value: unknown): value is SomeType { ... }   // 1 — re-authoring a foreign guard
```
```ts
if (!isRecord(value.someObject)) return false;                  // 2 — inlining foreign structure
if (!isNonEmptyString(value.someObject.field)) return false;
```
```ts
if (!("someObject" in value)) return false;                     // 3 — presence-only / vacuous check
```
```ts
if (!isRecord(value)) return false;                             // 4 — shape check for an owned class
if (!isNonEmptyString(value.firstField)) return false;          //     (use instanceof)
```

Re-authoring drifts from the owner's definition; inlining is the same violation with the function name deleted; a vacuous `isRecord` where the type has structure is omission; a shape check for an owned class duplicates its constructor and accepts plain objects the constructor never produced.
