# Plan-only packages and plan-only folders

Part of [Package, Node Folder, and Executable-Spec Structure](../workplan-structure.md).

Unbuilt work is a **plan-only package** or **plan-only folder**: its level's built form with the implementation content left empty.

- **Plan-only package.** A package build manifest (`Cargo.toml` in Rust; the package manifest the bound toolchain reads in TypeScript) declaring its edges plus a package module root (`src/lib.rs` in Rust; package root module in TypeScript) holding only its package documentation, building cleanly as an empty package.
- **Plan-only folder.** Inside a package, a folder declared at the package root whose folder module root (`src/<folder>/mod.rs` in Rust; `src/<folder>/<folder>.ts` in TypeScript) holds **only** its module documentation (cross-references, `Requirements:` tags, and branch contract), building cleanly as an empty module (accompanied, where the folder's dependency-map row declares a microbenchmark, by an empty plan-only `src/<folder>/bench.rs` registered as a `harness = false` `[[bench]]` target in Rust, or an empty plan-only `src/<folder>/<folder>.bench.ts` omitted from package `exports` in TypeScript).
- A plan-only folder is a planned node, not a stub. The no-stubs and every-file-once rules explicitly admit rewriting that folder module root (and any plan-only benchmark file) across the folder's build steps before its node commit.
