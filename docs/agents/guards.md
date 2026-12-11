# Guards

A guard takes `unknown` and decides whether a value is a member of a production type, narrowing it for the compiler. The guard file provides one guard for every type the interface **owns**.

Cited by: planning view (TypeScript node folders) and implementation view (TypeScript `guard` step). Governed by all Process topics.

## Purpose — the three jobs a guard does

1. **Narrow `unknown` at a runtime boundary** — data from configuration documents, wire JSON, an API, or user input, where the compiler has no jurisdiction over shape.
2. **Enforce invariants the type system cannot express** — non-empty strings, numeric ranges, enum membership, cross-field rules ("`mode` `"custom"` requires `customLimit`"). The compiler checks shape; the guard checks content.
3. **Channel management** — a runtime tripwire so a half-formed object hits a brick wall at every untrusted boundary crossing, regardless of who authored the producer.

The guard is only a tripwire if the guard itself is complete. The thing that certifies completeness is the guard **test** (see [tests](tests.md#guard)) — the per-property case checklist. Guard without guard-test is a tripwire the author can quietly disconnect.

## Guard everything (TypeScript implementer) — uniformity, no judgment

In TypeScript, write a guard for **every** type the interface exports, deps included. The implementer never classifies a type as "needs a guard or not" — every owned type gets one.

Rust has no separate guard file (see [workplan-structure](workplan-structure.md#element-files-by-language)); a Rust intake function narrows untrusted input on entry as [Guard on entry](#guard-on-entry--validating-functions-take-unknown) shows, and family-boundary products in both Rust and TypeScript validate through their owning product package's receipt decoder (see [Family product boundaries](#family-product-boundaries-use-the-owning-packages-receipt-decoder) below).

The **body** of each guard is what varies, and choosing it is author guidance, not implementer judgment:

- **Data types** (payload, params, produced objects) → check invariants: presence, non-empty, ranges, enum membership, cross-field rules, and the type of every property (delegating to owned or imported guards).
- **Deps / behavior types** → presence-of-method checks only. These are shallow by nature: a guard can assert `typeof x.warn === "function"`, never that it behaves. A passing deps-guard test proves presence, never behavior — never read it as behavioral coverage.

## The one rule — authorship, not invocation

A guard is **written** in exactly one file: the guard file of the interface that owns the type. A guard is **called** from every guard that validates an object containing that type.

"Guards do not guard imported symbols" means: do not **write** a guard for an imported type here. It does **not** mean the property is unchecked. Every property of every owned object is checked, always. The only question is where the check comes from — written here, or imported from the type's owner.

### Per-property decision procedure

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
## Finding the imported guard — search the predicate, never a name

You do not guess guard names. A wrong guess followed by "no guard exists" is a failed task. Guard names are guesses; type predicates are facts. Any guard for type `SomeType`, whatever it is named, contains `is SomeType` in its signature — that is what makes it a guard for that type. Search on the **type** name, never the **property** name.

Run these in order; stop at the first hit:

1. Resolve the property's real type and its home interface/import.
2. Search the owning folder for `is SomeType`.
3. Search the whole repo for `is SomeType` (shared guards live in shared packages).
4. Search for existing callers — another guard already importing it. Copy its import.

Only if every search returns nothing may you report no guard exists, and the halt report must include the exact patterns you searched and where. A halt report without search evidence is a guess.

The owning-folder search is a fast path, not a boundary. The owning folder is where the guard *should* be, so it is worth trying first — but a miss there proves nothing, and the whole-repo search is not optional after it. The general rule is owned by [tdd-ordering](tdd-ordering.md#search-the-invariant-never-the-convention): search the structural invariant, never the name or the placement, because those describe where the codebase is going and not the code you are searching.

### What the search finds is not always a whole guard

A search that finds something ends in one of the states below; a search that finds nothing ends in [Missing guard → halt](#missing-guard--halt) (see [tdd-ordering](tdd-ordering.md#outcomes-of-the-search)).

**A compliant guard in its owning module that checks what you need.** Import it from its owning folder path and call it. Do not write a second guard for a type that already has one.

**A guard in the wrong owner, under a non-compliant name, or that does not check what you need** — placed outside its owning interface's folder, vacuous where the type has structure, or silent on an invariant you require. Report a discovery naming the owning folder and the required correction (see [discovery-halt](discovery-halt.md)) and halt. Do not compensate by inlining the missing check at your call site: that is the *inlining foreign structure* substitute below, and it drifts from the owner's definition the moment the type changes.

**More than one guard for the same type.** Report both and halt so the duplicate can be resolved in its owning folder. Calling the wrong one silently entrenches it.

<a id="guard-on-entry--validating-functions-take-unknown"></a>
## Guard on entry — validating functions take `unknown`

A function that runtime-validates an untrusted external parameter (configuration intake, member settings-document admission, or driving-adapter inbound message parsing) accepts **untrusted input**: in TypeScript that parameter is typed `unknown` and narrowed on the first line (in Rust `serde_json::Value` or `&[u8]` narrowed via `TryFrom` or an intake decoder). See [types](types.md) for the boundary carve-out.

```ts
export async function myFunction(
  deps: MyFunctionDeps,
  params: MyFunctionParams,
  payload: unknown,
): Promise<MyFunctionReturn> {
  if (!isMyFunctionPayload(payload)) {
    return { ok: false, error: new MyFunctionValidationError({ field: "payload" }) };
  }
  const { target } = payload; // narrowed to MyFunctionPayload for the whole body
  return performOperation(deps, params, target);
}
```

```rust
pub fn my_function(
    deps: &MyFunctionDeps,
    params: MyFunctionParams,
    payload: serde_json::Value,
) -> MyFunctionReturn {
    let payload = match MyFunctionPayload::try_from(payload) {
        Ok(payload) => payload,
        Err(error) => return Err(MyFunctionErrorReturn::Validation(error)),
    };
    let MyFunctionPayload { target, .. } = &payload; // narrowed to MyFunctionPayload for the whole body
    perform_operation(deps, params, target)
}
```

The guard is the single source of truth for untrusted shape validity. The function body consumes it and never re-implements shape-checking by hand.

A failed guard **returns the function's error arm — it never throws** (returning a configuration refusal during configuration/settings intake or a value refusal on runtime inbound messages). `unknown` does not retire the payload type: `MyFunctionPayload` is the guard's narrowing target, still defined, mocked, and guard-tested. Guard once, here — downstream functions receive the narrowed type in the trusted form and never re-guard it (see [composition](composition.md#the-validating-form--what-changes-what-does-not)).

### Family product boundaries use the owning package's receipt decoder

Across a family boundary in both Rust and TypeScript, products travel inside their owning product package's wrapper (form descriptor plus private canonical encoding) rather than as raw `unknown` (see [families](families.md#family-boundary-types)). On receipt, a concrete or adapter runs its family's acceptance function over the received form descriptors first, then calls the owning product package's **receipt decoder** — which serves as the form's conformance check, decoding and validating every declared form property (and cross-input relations) before returning that form's typed view. Consumers never hand-roll structural checks over raw product encodings.

<a id="classes--instanceof-for-owned-classes-shape-for-their-params"></a>
## Classes — `instanceof` for owned classes, shape for their params

"Guard everything" applies to classes in TypeScript, and the guard **body** follows the role the class plays (the two admitted roles are owned by [composition](composition.md#classes--two-admitted-roles-and-how-the-signature-maps)).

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

## Forbidden substitutes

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

## Missing guard → halt

If the owning interface's guard file exports no guard for an imported type: do not write it here, do not inline it, do not weaken the check, do not skip the property. Stop and report the type name, the property that needs it, the guard file you checked, and that the owner must export the guard first. See [discovery-halt](discovery-halt.md).

**Halting with that report is the successful outcome.** A compiling guard produced by any forbidden substitute is a failed task.

## Precedence

This topic outranks the statement of work. Any folder contract or edit that inlines a foreign type's structure, omits a required check, bypasses a product package's receipt decoder at a family boundary, or writes a guard for a type this folder does not own is defective — comply with this topic and report the discrepancy.


