# Naming — symbols per owned object type and function

Part of [Mocks](../mocks.md).

Use production names. Per owned object type:

- `ObjectNameOverrides` / `MyObjectOverrides` — the override type
- `buildObjectName` / `build_my_object` — the builder
- `ObjectNameCorruptions` / `MyObjectCorruptions` — the corruption type (where an untrusted intake form exists)
- `invalidateObjectName` / `invalidate_my_object` — the invalidator (where an untrusted intake form exists)

Per owned standalone function, generate `mockFunctionName` / `mock_function_name`. Do not append ad-hoc descriptors (`Default`, `NoOverrides`, `Unit`, `Integration`, `InvalidObjectName`).
