# Bottom-up across packages and node folders

Part of [TDD & Dependency Ordering](../tdd-ordering.md).

- **Leaf-to-entry folder order.** Within a family package, node folders build from leaf product and declaration types up through the port interface and acceptance function to the family call (and port substitute).
- **Acyclic readiness.** Because plan-only packages and plan-only folders build empty and the workspace graph is strictly acyclic, a node folder is ready to build and check as soon as its module documentation is committed and the folders it depends on are done. Building a folder touches no other folder, and the node commit holds that finished folder alone.
