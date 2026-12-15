# Executable spec in module documentation

Part of [Package, Node Folder, and Executable-Spec Structure](../workplan-structure.md).

Each planned or built folder's module documentation carries:

1. **Cross-references** to the module path of every folder it depends on.
2. **A non-empty structured `Requirements:` list** of its assigned requirement tags (`REQ-ID` or `REQ-ID@vN`). Application requirements are assigned **only** to their owning application folders, never to a measurement or compatibility harness.
3. **A branch contract** for each function the folder holds, stating per named branch tag (`BRANCH-ID` or `BRANCH-ID@vN`):
   - **Condition** — the input state, receipt check, or port state selecting this branch;
   - **Decision** — the conformance check, guard, or comparison applied;
   - **Dependency called** — which injected port or inner family call is invoked, if any;
   - **Outcome** — the exact output product/value returned or typed error raised/propagated.

4. **A `Coupled:` line**, only while a released [correction](../../../process/roles/planning/correction.md) has made the folder part of a coupled revision set: the module path of each other folder of the set. [revise](../../../process/roles/implementation/revise.md) removes it once the set is revised, and the coupled revision commit lands without it.

A folder that holds a function has a non-empty branch contract. A folder that holds only types or an interface has **no** branch contract; it proves its requirement tags through executable documentation examples where the folder is public and through tagged in-folder unit tests where the folder is package-visible.

**Rationale.** Where an element's choice — a branch's decision, a bound, a scope, a lock order, a structural split — does not follow from the requirement it serves, the module documentation states why beside the element, declaratively, as a reason that holds now. A rationale never narrates how the element came to be.

```rust
// src/my_stage/mod.rs — Rust module-documentation executable spec
//! Bounded stage transform over [`crate::my_product`] and [`other_pkg::store_port`].
//!
//! Requirements:
//! - `REQ-STAGE-ACCEPT`
//! - `REQ-STAGE-CUSTODY@v2`
//!
//! Branches (`invoke`):
//! - `BRANCH-UNACCEPTED-FORM`: Condition: received form descriptor not accepted by declaration.
//!   Decision: family acceptance function refuses descriptor before decode. Dependency: none.
//!   Outcome: returns `MyFamilyError` (`ValueRefusal`, `ReceiptFormRefusal`, unconsumed single-use input).
//! - `BRANCH-COMMIT-SUCCESS@v2`: Condition: accepted form and valid encoding.
//!   Decision: receipt decoder produces typed view; store takes custody. Dependency: `store_port::record`.
//!   Outcome: commits single-use wrapper and returns encoded `MyFamilyOutput`.
```

```ts
// src/myStage/myStage.ts — TypeScript module-documentation executable spec
/**
 * @module myStage
 * Bounded stage transform over {@link ../myProduct/myProduct.ts} and {@link @workspace/store-port/call}.
 *
 * Requirements:
 * - `REQ-STAGE-ACCEPT`
 * - `REQ-STAGE-CUSTODY@v2`
 *
 * Branches (`invoke`):
 * - `BRANCH-UNACCEPTED-FORM`: Condition: received form descriptor not accepted by declaration.
 *   Decision: family acceptance refuses descriptor before decode. Dependency: none.
 *   Outcome: returns `MyFamilyError` (`valueRefusal`, `receiptFormRefusal`, unconsumed single-use input).
 * - `BRANCH-COMMIT-SUCCESS@v2`: Condition: accepted form and valid encoding.
 *   Decision: receipt decoder produces typed view; store takes custody. Dependency: `storePort.record`.
 *   Outcome: commits single-use wrapper and returns encoded `MyFamilyOutput`.
 */
```
