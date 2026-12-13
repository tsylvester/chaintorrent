# Edges and documentation verification

Part of [Package, Node Folder, and Executable-Spec Structure](../workplan-structure.md).

- **Definition.** A folder's edges are every folder it names in its own package or another — every source path or `import`/`use` naming another folder, and every cross-reference in its module documentation. Module documentation cross-references the **module path** of each folder it depends on (`[`crate::other_folder`]` or `[`other_pkg::other_folder`]` in Rust; `{@link @workspace/other-pkg/other-folder}` or module link in TypeScript), **never** an item inside one. A plan-only folder's edges are its module-documentation cross-references alone.
- **Planning updates.**
  - Planning a **new** folder declares it in its package root with non-empty `Requirements:` tags and, where it holds a function, a non-empty branch contract.
  - Planning a **change to a built folder** updates its module-documentation cross-references, adds any new package dependencies to its build manifest, updates or versions its affected requirement tags (`REQ-ID@vN`), and adds, removes, or versions affected branch tags (`BRANCH-ID@vN`) in its branch contract — so the walk detects every amended obligation from module documentation alone without planning roles editing test files.
- **Verification.** Every build check runs the documentation tool (allowlisted in [terminal-policy](../../../process/terminal-policy.md) for all build and lint roles) over private and public items alike with unresolved references denied (`cargo doc --no-deps --document-private-items` in Rust; `deno doc --lint` / JSDoc link verification in TypeScript). Package cycles and folder cycles across the workspace graph are forbidden and refused by the walk as defects.
