# Flat node folders and no barrel re-exports

Part of [Boundaries](../boundaries.md).

A node is a folder, and a package is a folder holding flat child node folders beneath its library module root. Node folders never nest inside other node folders. An executable package wraps a thin binary or CLI entrypoint around its library root so documentation tests and module checks run uniformly.

Barrel re-export modules (`provides.rs`, `*.provides.ts`, `index.ts`) and package-root re-exports (`pub use` at `lib.rs`, `export *` at a package root) are prohibited. Callers always import symbols through the owning node folder's module path.

## The Rust form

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

## The TypeScript form

A TypeScript package holds flat child node folders beneath its `src/` library root (`src/myEntry/`). No `*.provides.ts` or `index.ts` barrel re-export files exist. Exported entry folders are exposed by their folder module path through explicit subpath entries in the package build manifest's `exports`, and internal helper or concrete-type folders are omitted from `exports` so external packages cannot import them:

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
