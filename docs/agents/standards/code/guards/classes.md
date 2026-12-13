# Classes — `instanceof` for owned classes, shape for their params

Part of [Guards](../guards.md).

"Guard everything" applies to classes in TypeScript, and the guard **body** follows the role the class plays (the two admitted roles are owned by [composition](../composition/classes.md)).

**An injected adapter** is guarded through the interface it implements, never through the class. That interface is a deps/behavior type, so its guard is the presence-of-method check described above — `typeof value.invoke === "function"` — and nothing deeper.

**An owned class the code constructs** (including product wrappers, secret wrappers, single-use wrappers, domain entities, and error classes) is guarded by `instanceof`:

```ts
export function isMyEntity(value: unknown): value is MyEntity {
  return value instanceof MyEntity;
}
```

This is the complete check, not a shortcut. The constructor or owning encoder is the type's only producer, so membership is nominal: if it was constructed, it is valid, and if it was not, no property-by-property inspection can make it a member. A hand-rolled shape check for an owned class is the re-authoring defect below — it duplicates the class definition and drifts from it the moment a field changes.

**The shape check belongs on the constructor params.** That object type is where untrusted data enters, and it takes a full data guard — `isMyEntityConstructorParams` — checking presence, invariants, and the type of every property, per the per-property procedure above.

A class instance is never a wire boundary type. Serialization yields a plain object or bytes, which are params-shaped or product-encoded, not an instance. Guard or decode those first, then construct.
