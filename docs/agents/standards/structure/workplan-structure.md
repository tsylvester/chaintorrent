# Package, Node Folder, and Executable-Spec Structure

The statement of work lives directly inside the application as **plan-only packages**, **plan-only node folders**, and **module documentation** carrying structured requirement tags and branch contracts. Separate markdown checkbox workplans and `Commit` checkboxes are retired. This topic owns package and node-folder anatomy, plan-only folders, edges, executable module documentation, commits, and the orchestrator's walk across Rust and TypeScript; [tdd-ordering](tdd-ordering.md) owns the intra-folder and inter-folder build order.

Cited by: planning view (`refine`, `frame`, `plan`, `generate`, `validate`, `fix`, `correction`) and implementation view (`implement`, `revise`, `lint-complaint`, `test-failure`, `orchestrate`). Governed by all Process topics.

## Members

- [Tautological, stateless, and unnumbered](workplan-structure/wording.md)
- [Package and node-folder anatomy](workplan-structure/anatomy.md)
- [Plan-only packages and plan-only folders](workplan-structure/plan-only.md)
- [Adopted code](workplan-structure/adopted.md)
- [Edges and documentation verification](workplan-structure/edges.md)
- [Executable spec in module documentation](workplan-structure/executable-spec.md)
- [Tag matching and obligation surfaces](workplan-structure/tag-matching.md)
- [Element files by language](workplan-structure/element-files.md)
- [Commits and package build unit](workplan-structure/commits.md)
- [The walk and progress](workplan-structure/walk.md)

## Precedence

This topic outranks any individual plan or prompt. Any work that introduces external markdown checkbox workplans, nests node folders, omits `Requirements:` tags or function branch contracts, assigns application requirements to a harness, omits `@vN` tag versioning when amending a built folder, suppresses plan-only unused warnings in source code, or carries cross-folder integration entries is defective — comply with this topic and report the discrepancy.
