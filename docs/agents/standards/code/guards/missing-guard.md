# Missing guard → halt

Part of [Guards](../guards.md).

If the owning interface's guard file exports no guard for an imported type: do not write it here, do not inline it, do not weaken the check, do not skip the property. Stop and report the type name, the property that needs it, the guard file you checked, and that the owner must export the guard first. See [discovery-halt](../../../process/turn/discovery-halt.md).

**Halting with that report is the successful outcome.** A compiling guard produced by any forbidden substitute is a failed task.
