# Package and node-folder anatomy

Part of [Package, Node Folder, and Executable-Spec Structure](../workplan-structure.md).

- **Node = folder; package = flat child node folders.** A node is a folder, and a package is a folder holding flat child node folders beneath its library module root (`src/lib.rs` in Rust; `src/` in TypeScript). Node folders **never nest** inside other node folders. An executable package wraps a thin binary or CLI entrypoint (`src/main.rs` in Rust; thin CLI entrypoint in TypeScript) around its library root so documentation tests and module checks run uniformly.
- **No cross-folder edits when building.** A plan-only package's build manifest declares every sibling and third-party dependency its folders will use, and a plan-only folder is declared in its package root when planned, so building a node folder edits **no other folder**.
