# A run is a turn

Part of [Orchestration](../orchestration.md).

An orchestrated run is one turn. Where a topic says to halt and wait, the run ends and returns its report; the [orchestrator](../roles/orchestrators/orchestrate.md) is the next speaker, and a run never waits for an answer inside itself. The role declaration and role prompt name the files the run may write for its selection; that scope replaces the single-file interactive limit of [loop](../turn/loop.md), and nothing outside it is written. Where its selection names a worktree, the run writes its product beneath that worktree, reads its product's files there and every other file in the main checkout, scopes each check it runs to that worktree, and writes each receipt there; it writes nothing outside its worktree.
