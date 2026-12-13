# Deps are trusted — jurisdiction

Part of [Dependency Injection](../dependency-injection.md).

`deps` are constructed in trusted TypeScript or Rust by the composition root and are never serialized. The compiler has full jurisdiction over how they are wired:

- `deps` is typed **strong** (by dynamically dispatchable port interfaces or algebraic trait bounds), never `unknown`, and never guarded at function entry.
- Typing `deps` as `unknown` would blind the compiler where it is competent and defeat DI. See [composition](../composition/parameter-jurisdiction.md) and [guards](../guards.md).
