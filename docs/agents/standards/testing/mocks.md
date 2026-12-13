# Mocks

Test-support files provide reusable builders, invalidators, function mocks, multi-sample product form builders, malformed-encoding generators, and external-service port substitutes for the symbols a folder or package **owns**. All test-support items live behind the dedicated `test-support` Cargo feature in Rust and dedicated `/test-support` exports (`*.mock.ts`) excluded from production bundles in TypeScript.

Cited by: planning view (product, family, concrete, and adapter folders) and implementation view (builders/mock step, unit tests, guard tests, contract tests, and plan tests). Governed by all Process topics.

## Members

- [Purpose and ownership](mocks/purpose-and-ownership.md)
- [Naming — symbols per owned object type and function](mocks/naming.md)
- [Builders — valid objects only](mocks/builders.md)
- [Invalidators — corruption, typed `unknown`](mocks/invalidators.md)
- [Function mocks — the production function, nothing else](mocks/function-mocks.md)
- [Classes — decompose, never mock the class](mocks/classes.md)
- [Product form builders and malformed-encoding generators (Rust and TypeScript)](mocks/product-form-generators.md)
- [Port substitutes (Rust and TypeScript)](mocks/port-substitutes.md)
- [Private external-runtime counterparts (e.g., Solidity)](mocks/external-runtime-counterparts.md)
- [Residual limitation — TypeScript `exactOptionalPropertyTypes`](mocks/residual-limitation.md)

## Precedence

This topic outranks the statement of work. Any plan or implementation that puts a `Mock` variant into a family's production identifier or selection type, adds a `Default` bound on a generic type parameter to manufacture a fixture, exports single-instance-only product builders where multi-sample seeded form builders are required, uses a stateless stub in place of a service family's stateful port substitute, wraps or configures function mocks with options bags or call arrays, spreads or casts a TypeScript class instance, or uses a wrong-owner mock instead of halting with a discovery is defective — comply with this topic and report the discrepancy.
