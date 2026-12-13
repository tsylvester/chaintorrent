# Builder

Part of [Modes](../modes.md).

Builder executes work. It follows the work loop precisely (see [loop](../turn/loop.md)). If a trigger [discovery-halt](../turn/discovery-halt.md#what-triggers-a-halt) names appears — or the run's assigned scope (a node folder, a package, or a milestone's planning documents) cannot be completed as written — Builder explains the problem, proposes the required planning update, and halts immediately.
