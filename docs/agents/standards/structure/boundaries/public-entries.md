# Public entries vs package-visible folders

Part of [Boundaries](../boundaries.md).

An **exported entry folder** (`pub mod` in `src/lib.rs` in Rust; listed in package `exports` in TypeScript) is part of the package's public surface. Its requirement tags are proven on the public surface through executable documentation examples (`///` doctests in Rust; `@example` JSDoc doctests in TypeScript), supplemented by unit and contract tests for private branches and declarations.

A **package-visible folder** (`pub(crate) mod` in Rust; omitted from package `exports` in TypeScript) is internal to its package. Nothing outside the package imports it, and its requirement tags are proven through tagged in-folder unit tests.
