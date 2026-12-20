# TDD & Dependency Ordering

Work proceeds test-first, in bottom-up dependency order across packages, node folders, and files inside each node folder. This topic owns the TDD cycle, intra-folder and inter-folder dependency order, and the locate-before-create search procedure across Rust and TypeScript; [workplan-structure](workplan-structure.md) owns package, node-folder, and module-documentation anatomy.

Cited by: planning view (`refine`, `frame`, `plan`, `generate`) and implementation view (`implement`, `revise`, `test-failure`, `optimize`, and every element prompt). Governed by all Process topics.

## Members

- [Intra-folder dependency order and RED proof](tdd-ordering/folder-order.md)
- [Bottom-up across packages and node folders](tdd-ordering/bottom-up.md)
- [Locate before create](tdd-ordering/locate-before-create.md)

## Precedence

This topic outranks the statement of work. Any step that writes a conformance check, guard, or implementation before its test, builds a consumer ahead of its producer package or folder, touches another folder during a node-folder build, uses a wrong-owner symbol instead of halting with a discovery, or introduces a cycle between unbuilt folders is defective — comply with this topic and report the discrepancy.
