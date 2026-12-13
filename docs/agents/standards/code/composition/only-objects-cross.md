# Only objects cross

Part of [Composition](../composition.md).

No adapter, concrete, or callback is ever returned to a caller. Collaborators are built at the composition root and passed down as dependencies, never handed back up. Every call takes typed request/input objects and returns a typed output object or typed error.
