---
name: provide
description: provide
disable-model-invocation: true
---
# Retired Skill — Barrel Re-Export Modules (`provides`) Are Retired

Barrel re-export modules (`provides.rs`, `*.provides.ts`, `index.ts`) and package-root re-exports are retired (`docs/agents/standards/structure/boundaries.md`).

Exported entry folders are declared directly at the package root (`pub mod <folder>;` in `src/lib.rs` in Rust; explicit `./<folder>` subpath entries in `package.json` / `deno.json` `exports` in TypeScript) with internal helper and concrete-type folders kept package-visible only (`pub(crate) mod` in Rust; omitted from `exports` in TypeScript). Do not create or edit any `provides` file; report that barrel modules are retired and halt.


