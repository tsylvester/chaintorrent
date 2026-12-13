# Contract tests (Rust and TypeScript)

Part of [Contract, Port, Plan, and Boundary Integration Tests](../integration.md).

## The form is the contract

A form is the contract between a producer and its consumers (see [families](../../../families/boundary-products.md)). A consumer reads a product only through the form's typed view returned by the owning product package's receipt decoder, so it relies on no property the form does not declare. No cross-folder integration entry is ever carried between folders.

## Owning product-package conformance tests

The package owning a product type defines, for each form of that type, its typed view, its encoder, and its receipt decoder (which is the form's conformance check, taking related inputs too where the form states a relation). Behind the dedicated `test-support` feature (Rust) or `/test-support` export (TypeScript), it exports per-form multi-sample builders (covering every closed descriptor variant, every declared bound, and seeded interior range instances, plus related input tuples for relational forms) and malformed-encoding generators under valid descriptors, with minimal-failing-case shrinking and persisted regression cases replayed first (see [mocks](../../mocks/product-form-generators.md)).

The owning package's own tests prove:

- every instance emitted by every form builder passes the receipt decoder conformance check; and
- every case emitted by every malformed-encoding generator fails the conformance check.

## Producer contract tests

Behind test-support, product and family packages export reusable **producer-contract test runners**. Each concrete or adapter package runs them in its own test target against its implementation over form-builder instances of every accepted input form and input combination, proving every emitted output passes the conformance check for the computed output form.

## Consumer contract tests and bounded descriptor refusals

Each concrete or adapter package likewise runs the reusable **consumer-contract test runner** in its own test target over instances from the consumed product packages:

- every accepted form (and accepted multi-input combination, with related tuples where a relation is declared) succeeds;
- every variant of the closed form-descriptor type that the consumer does not accept is refused;
- for each accepted descriptor variant, acceptance holds **at each declared bound** and refusal holds **just outside each declared bound**; and
- malformed encodings or invalid values under an accepted form descriptor fail with a `ValueRefusal` (returning any unconsumed single-use inputs inside the error).

## No producer-consumer stage pairs

**No test names a producer-consumer pair of plan stages.** Every constraint is declared against a consumed form, and both producers and consumers are proven against the same receipt-decoder conformance check, so form matching in the fold covers every edge any plan can contain.

A concrete's inner call is part of its own transform, not a plan edge: the concrete's producer and consumer contract tests wire it with the real inner concretes its declaration names, or with the port substitute where the inner family is an adapter.
