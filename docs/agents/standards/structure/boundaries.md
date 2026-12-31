# Boundaries

A package holds flat child node folders beneath its library module root, declares exported entry folders at its package root without barrel re-exports, and obeys strict package-level and folder-level dependency boundaries. This topic owns package and node-folder visibility, placement, and dependency directionality across Rust and TypeScript.

Cited by: planning view (package and folder layout, `frame` and `plan` roles) and implementation view (every package root and node folder). Governed by all Process topics.

## Members

- [Flat node folders and no barrel re-exports](boundaries/flat-folders.md)
- [Public entries vs package-visible folders](boundaries/public-entries.md)
- [Package placement and dependency boundary](boundaries/placement.md)
- [Directionality and strict acyclicity](boundaries/directionality.md)

## Precedence

This topic outranks the statement of work. Any plan or edit that nests a node folder inside another node folder, adds a `provides` or `index` barrel or package-root re-export, makes production code outside a composition root depend on a concrete or adapter package, leaks a concrete's private input/output or vendor types, violates layer-rank monotonicity or introduces a sibling-core or core-to-product dependency, introduces a conceptual reverse dependency into an abstraction, or introduces a package, folder, or declaration cycle is defective — comply with this topic and report the discrepancy.
