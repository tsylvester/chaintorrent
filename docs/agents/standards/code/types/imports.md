# Imports

Part of [Types](../types.md).

- In TypeScript: use `import type { … }` for type-only imports. The `type` modifier is required wherever every imported symbol is a type, so type elision is explicit.
- Never import an entire library with `*`.
- Never alias imports (`import { a as b }` in TypeScript; `use path::Item as Other` in Rust).
- Barrel re-export modules and package-root re-exports are prohibited in both TypeScript and Rust (see [boundaries](../../structure/boundaries.md)). Callers import directly from the exporting node folder's module path — in TypeScript via the folder's subpath export or folder module root without `export *` barrels, and in Rust via `use pkg::folder::Item` or `use crate::folder::Item` with no `use path::*`.
