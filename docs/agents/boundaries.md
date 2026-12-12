# Boundaries

A package holds flat child node folders beneath its library module root, declares exported entry folders at its package root without barrel re-exports, and obeys strict package-level and folder-level dependency boundaries. This topic owns package and node-folder visibility, placement, and dependency directionality across Rust and TypeScript.

Cited by: planning view (package and folder layout, `frame` and `plan` roles) and implementation view (every package root and node folder). Governed by all Process topics.

## Flat node folders and no barrel re-exports

A node is a folder, and a package is a folder holding flat child node folders beneath its library module root. Node folders never nest inside other node folders. An executable package wraps a thin binary or CLI entrypoint around its library root so documentation tests and module checks run uniformly.

Barrel re-export modules (`provides.rs`, `*.provides.ts`, `index.ts`) and package-root re-exports (`pub use` at `lib.rs`, `export *` at a package root) are prohibited. Callers always import symbols through the owning node folder's module path.

### The Rust form

`src/lib.rs` holds package documentation and declares exported entry folders `pub mod` and internal helper or concrete-type folders `pub(crate) mod`, with no root `pub use`:

```rust
// src/lib.rs
//! Package documentation.

pub mod my_entry;
pub(crate) mod my_internal_helper;
```

Inside a node folder, `mod.rs` is the folder's module root: it carries the folder's module documentation, wires the folder's internal files (`interface.rs`, `test.rs`, and test-support items behind `#[cfg(any(test, feature = "test-support"))]`), and exposes the folder's items at `my_package::my_entry::MyItem`:

```rust
// src/my_entry/mod.rs
//! Module documentation, cross-references, Requirements, and branch contract.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

pub use self::interface::{MyEntryDeps, MyEntryError, MyEntryParams, MyEntryPayload, MyEntryReturn, MyEntrySuccess};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{MyEntryParamsOverrides, build_my_entry_params};

pub fn my_entry(deps: &MyEntryDeps, params: MyEntryParams, payload: MyEntryPayload) -> MyEntryReturn { … }
```

### The TypeScript form

A TypeScript package holds flat child node folders beneath its `src/` library root (`src/myEntry/`). No `*.provides.ts` or `index.ts` barrel re-export files exist. Exported entry folders are exposed by their folder module path through explicit subpath entries in `package.json` or `deno.json`, and internal helper or concrete-type folders are omitted from `exports` so external packages cannot import them:

```json
{
  "name": "@workspace/my-package",
  "exports": {
    "./my-entry": "./src/myEntry/myEntry.ts",
    "./my-entry/interface": "./src/myEntry/myEntry.interface.ts",
    "./my-entry/guard": "./src/myEntry/myEntry.guard.ts",
    "./my-entry/test-support": "./src/myEntry/myEntry.mock.ts"
  }
}
```

Test-support exports (builders, invalidators, form generators, contract runners, and port substitutes) live behind the dedicated `test-support` Cargo feature in Rust and dedicated `/test-support` subpath exports in TypeScript, excluded from production binaries and bundles.

<a id="public-entries"></a>
## Public entries vs package-visible folders

An **exported entry folder** (`pub mod` in `src/lib.rs` in Rust; listed in package `exports` in TypeScript) is part of the package's public surface. Its requirement tags are proven on the public surface through executable documentation examples (`///` doctests in Rust; `@example` JSDoc doctests in TypeScript), supplemented by unit and contract tests for private branches and declarations.

A **package-visible folder** (`pub(crate) mod` in Rust; omitted from package `exports` in TypeScript) is internal to its package. Nothing outside the package imports it, and its requirement tags are proven through tagged in-folder unit tests.

## Package placement and dependency boundary

- **Family packages.** A family's package is the port for its concretes and adapters. It holds its product and boundary types, declaration and selection types, dynamically dispatchable port interface, acceptance function, family call, reconciliation entrypoint (where irreversible), port substitute (behind test-support), and family-owned helpers — each in its own flat node folder ordered from leaf types up to the family call.
- **Shared-product packages.** A product type produced by one family lives in that family's package; a product type produced by more than one family lives in a shared-product package below all of them.
- **Algebraic-capability packages.** Shared algebraic traits/interfaces and implementations live in algebraic-capability packages below the concrete packages that use them.
- **Permanent placement.** Every family, shared-product, and algebraic-capability package is built in its permanent location ahead of its first dependent and is never nested inside a caller.
- **Concrete and adapter packages.** Each selectable concrete (one thin package per concrete identifier) and each adapter is its own package. It depends on its family package (and any shared-product, algebraic-capability, or third-party package it consumes), keeps its concrete input and output types, vendor types, and any owned external-runtime counterpart private, and exports only its constructor, declaration (or service-declaration reader), settings admission, member error type, and the public settings, params, deps, and return types their signatures name.
- **Dependency boundary.** Production code outside composition roots depends **only** on family and shared-product packages (plus algebraic-capability and third-party packages inside concrete or adapter packages). Only composition roots — and a concrete package's test target when wiring its declared inner concretes — depend on concrete or adapter packages. A measurement or compatibility harness is a driving composition root over the application's families and plans, never a parallel owner of application transforms or requirements.

## Directionality and strict acyclicity

- **Dependencies run strictly downward.** Consumers depend on family and shared-product ports; concrete and adapter packages depend inward on their family port and downward on algebraic-capability packages; composition roots sit at the top and wire them.
- **No reverse dependencies and no lateral violations.** Folders within a package depend only on lower folders in the same package or exported entry folders of declared dependency packages.
- **Zero cycles.** Package cycles, folder cycles (including module-documentation cross-reference edges), and declaration-graph inner-selection cycles are unconditionally forbidden and refused by the walk and pre-fold check as defects.

## Precedence

This topic outranks the statement of work. Any plan or edit that nests a node folder inside another node folder, adds a `provides` or `index` barrel or package-root re-export, makes production code outside a composition root depend on a concrete or adapter package, leaks a concrete's private input/output or vendor types, or introduces a package, folder, or declaration cycle is defective — comply with this topic and report the discrepancy.


