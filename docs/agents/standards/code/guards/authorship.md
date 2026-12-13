# The one rule — authorship, not invocation

Part of [Guards](../guards.md).

A guard is **written** in exactly one file: the guard file of the interface that owns the type. A guard is **called** from every guard that validates an object containing that type.

"Guards do not guard imported symbols" means: do not **write** a guard for an imported type here. It does **not** mean the property is unchecked. Every property of every owned object is checked, always. The only question is where the check comes from — written here, or imported from the type's owner.

## Per-property decision procedure

For each property of each owned object, ask one question: **which interface owns this property's type?**

1. **This interface** → call the guard written in this file.
2. **Another interface (or a shared type-guard package)** → import that interface's guard and call it.
3. **The owner's guard file has no guard for that type** → STOP. Report and halt.

There is no fourth option.

```ts
import { isRecord } from "../../_shared/utils/type-guards/type_guards.common.ts";
import { isSomeType } from "../somePath/somePath.guard.ts";
import type { LocalStatus, OwnedObject } from "./myInterface.interface.ts";

export function isLocalStatus(value: unknown): value is LocalStatus {
  return value === "pending" || value === "complete";     // owned → written here
}

export function isOwnedObject(value: unknown): value is OwnedObject {
  if (!isRecord(value)) return false;
  if (!("localSymbol" in value) || !("someObject" in value)) return false;
  if (!isLocalStatus(value.localSymbol)) return false;    // local type → local guard
  if (!isSomeType(value.someObject)) return false;        // imported type → imported guard, CALLED here
  return true;
}
```
