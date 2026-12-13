# Purpose and ownership

Part of [Mocks](../mocks.md).

## Purpose

- **Owned-object builders** generate valid production objects with overridable defaults.
- **Invalidators** generate corrupt untrusted runtime data (`unknown` in TypeScript; `serde_json::Value` in Rust).
- **Function mocks** are the production function type, with zero configuration wrappers or call recording.
- **Product form builders and malformed-encoding generators** (in product-owning packages) generate multi-sample boundary, variant, and seeded interior instances — plus malformed encodings with shrinking and persisted regression replay — for form, producer, and consumer contract tests.
- **Port substitutes** (in external-service family packages) are stateful in-memory implementations of the family's port interface covering every contract response, refusal, and mutable protocol state across calls.

TypeScript interface tests never use builders or mocks.

## Ownership

Provide test-support items **only** for symbols owned by the folder or package being built:

- an owned **object type** → a builder (`buildObjectName` / `build_my_object`), plus an invalidator (`invalidateObjectName` / `invalidate_my_object`) where the type has an untrusted intake form;
- an owned **product form** → a multi-sample seeded form builder and malformed-encoding generator in the owning product package (see [Product form builders and malformed-encoding generators](product-form-generators.md));
- an owned **external-service family port** → a stateful in-memory port substitute (and reusable port-contract test runner) in that family's package (see [Port substitutes](port-substitutes.md));
- an owned **standalone function** → a function mock (`mockFunctionName` / `mock_function_name`).

Every symbol this ownership rule requires is provided whether or not a consumer uses it today. An enum, a union or string-literal alias, a constant, or a TypeScript guard takes no mock of its own (each object-type member of a union gets its own builder).

Do **not** mock:

- symbols imported from another folder or package;
- third-party vendor clients directly (wrap external services in an adapter implementing a family port, and use the family package's port substitute);
- wrappers around another folder's builder or substitute.

### Locating an existing builder, mock, or port substitute

Search on the structural invariant rather than guessing names (see [tdd-ordering](../../structure/tdd-ordering/locate-before-create.md)):

- **Builder** — returns the production type (`SomeType` in return position).
- **Function mock** — has the exact production function type (`: SomeFn`).
- **Port substitute** — implements the external-service family's port trait (`impl IMyServicePort for ...`) or TypeScript port interface (`: IMyServicePort`) inside the family package's test-support module.
- **Invalidator** — returns `unknown` (TypeScript) or `serde_json::Value` (Rust); find the type's builder first and inspect that mock file.

If a required builder, invalidator, form generator, or port substitute is missing, or exists in the wrong owner or under a non-compliant name, do **not** use a wrong-owner copy and do **not** hand-roll a duplicate inline — report a discovery naming the owning folder and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)).
