# Inner calls and value refusals

Part of [Families](../families.md).

- **Inner calls.** A concrete may invoke another family's call inside its transform and receive a product back. The inner selection is fixed per concrete identifier, declared on that concrete, and proven in the concrete's own producer and consumer contract tests (using the real inner concrete, or the port substitute where the inner family is an adapter). Where an inner call targets an adapter whose forms vary with the service, the concrete declares the forms it sends and accepts and the fold checks them against the service-read forms. The concrete's member error carries the inner family's error unchanged. An inner call with an irreversible side effect follows all irreversible-effect rules under an idempotency key derived from the enclosing stage's key and the inner call's identity.
- **Value refusal.** A value refusal partway through an admitted plan is distinct from a composition refusal: the plan was admitted, and a runtime payload value or outside service then failed stage validation.
