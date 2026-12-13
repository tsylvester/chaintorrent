# Product form builders and malformed-encoding generators (Rust and TypeScript)

Part of [Mocks](../mocks.md).

A form is the contract between every producer and consumer of a product (see [families](../../families/boundary-products.md)). Behind the dedicated `test-support` feature (Rust) or `/test-support` export (TypeScript), excluded from production binaries and bundles, the package owning a product type exports for **each form** of that product:

1. **Multi-sample form builder.** Emits valid product instances encoded through the owning package's encoder that cover:
   - every variant of the closed form-descriptor type;
   - every declared parameter and payload bound; and
   - instances generated across the interior of every declared range from a deterministic seeded strategy, emitting related input tuples where the form states a cross-input relation.
2. **Malformed-encoding generators.** Emit corrupt canonical encodings wrapped under valid form descriptors so receipt-decoder and consumer-contract tests prove value refusals on malformed wire data.
3. **Shrinking and persisted regression replay.** Any generated instance that fails a test is automatically reduced to a minimal failing case and persisted inside the owning package as a regression fixture, which is replayed **before** new seeded instances are generated on every test run.

The owning product package's own tests prove that every form-builder instance passes its receipt decoder (the form conformance check) and every malformed-encoding instance fails it. Product and family packages also export reusable producer-contract and consumer-contract test runners behind test-support (see [integrationTest](../scopes/integration/contract-tests.md)).
