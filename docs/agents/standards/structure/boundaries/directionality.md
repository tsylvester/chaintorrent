# Directionality and strict acyclicity

Part of [Boundaries](../boundaries.md).

- **Dependencies run strictly downward.** Consumers depend on family and shared-product ports; concrete and adapter packages depend inward on their family port and downward on algebraic-capability packages; composition roots sit at the top and wire them.
- **No reverse dependencies and no lateral violations.** Folders within a package depend only on lower folders in the same package or exported entry folders of declared dependency packages.
- **Zero cycles.** Package cycles, folder cycles (including module-documentation cross-reference edges), declaration-graph inner-selection cycles, and port operations that lead back to themselves when they run are unconditionally forbidden. The walk and the pre-fold check refuse the first three as defects, and review refuses the last.
