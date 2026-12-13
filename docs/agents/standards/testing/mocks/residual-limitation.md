# Residual limitation — TypeScript `exactOptionalPropertyTypes`

Part of [Mocks](../mocks.md).

In TypeScript, `Partial<T>` overrides admit explicit `undefined` (`buildMyObject({ first: undefined })`). Callers must omit properties rather than pass `undefined` until `exactOptionalPropertyTypes` is enabled across TypeScript packages. Rust `Option<T>` overrides have no such residual (`None` preserves the default).
